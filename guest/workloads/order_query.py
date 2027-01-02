#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Single-command order query for a managed WHP guest task (/task/argv).

Standalone: stdlib-only, no local imports, no network. It boots a private
temporary PostgreSQL 18 cluster that listens on a Unix socket only
(``listen_addresses = ''``), creates the trusted ``orders`` table for dataset
``D0`` (two rows ``(1,100,NULL)`` and ``(2,100,25)``) or ``D1`` (the same rows
after ``UPDATE orders SET discount = 0 WHERE discount IS NULL``), executes the
given SQL text exactly, and prints one line on stdout:

    CHRIX_ORDER=<compact single-line JSON>

with keys (sorted): ``data`` ("D0"/"D1"), ``loaded`` (lowercase SHA-256 of the
UTF-8 SQL text), ``observed`` (list of integers / null, e.g. [null,75]), ``ok``
(true), ``rows`` (row count). Nothing else is written to stdout; diagnostics go
to stderr. On failure stdout still gets one ``CHRIX_ORDER=`` line with
``ok:false``, ``observed:null`` and a short ``error``, and the exit code is 1.

Usage (argv tokens; each token is one NUL-separated element of /task/argv):

    python3 -B /opt/chrix-workloads/order_query.py <SQL> <D0|D1>

The SQL must return one integer/null column (for example
``SELECT subtotal - discount FROM orders ORDER BY id``). As guest root the
script drops every PostgreSQL child to uid/gid 65534 (override with
``--uid/--gid``); it never uses port 5432, the system cluster, host
credentials, or any network interface, and it always stops the temporary
postmaster and removes its temporary directory before printing the result.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import time

NULL_TOKEN = "__CHRIX_NULL__"
INT_RE = re.compile(r"^-?[0-9]+$")
PG_SUPERUSER = "pgprobe"
DATABASE = "dq"
SEED_ROWS = ((1, 100, None), (2, 100, 25))
BACKFILL_SQL = "UPDATE orders SET discount = 0 WHERE discount IS NULL"
DEFAULT_PG_BIN = "/usr/lib/postgresql/18/bin"
DEFAULT_UID = 65534
DEFAULT_GID = 65534
PREFIX = "CHRIX_ORDER="


class QueryFailure(RuntimeError):
    pass


def sql_literal(value):
    if value is None:
        return "NULL"
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"untrusted SQL literal: {value!r}")
    return str(value)


def seed_sql(data):
    rows = ", ".join(
        "(" + ", ".join(sql_literal(v) for v in row) + ")" for row in SEED_ROWS)
    statements = [
        "CREATE TABLE orders (id integer PRIMARY KEY, subtotal integer NOT NULL, discount integer)",
        f"INSERT INTO orders (id, subtotal, discount) VALUES {rows}",
    ]
    if data == "D1":
        statements.append(BACKFILL_SQL)
    return ";\n".join(statements) + ";\n"


def clean_env(work, pg_bin, app):
    return {
        "PATH": f"{pg_bin}:/usr/bin:/bin",
        "HOME": str(work / "home"),
        "LANG": "C",
        "LC_ALL": "C",
        "TZ": "UTC",
        "PGAPPNAME": app,
        "PGCONNECT_TIMEOUT": "5",
        "PGCLIENTENCODING": "UTF8",
        "PGOPTIONS": "-c statement_timeout=15000",
        "PGPASSFILE": "/dev/null",
        "PGSERVICEFILE": "/dev/null",
        "PSQLRC": "/dev/null",
        "PSQL_HISTORY": "/dev/null",
        "PYTHONDONTWRITEBYTECODE": "1",
    }


def tail(text, limit=500):
    text = (text or "").strip()
    return text if len(text) <= limit else "..." + text[-limit:]


class Query:
    def __init__(self, args):
        self.pg_bin = pathlib.Path(args.pg_bin)
        self.psql = self.pg_bin / "psql"
        self.sql = args.sql
        self.data = args.data.upper()
        self.is_root = os.geteuid() == 0
        if self.is_root:
            self.uid = DEFAULT_UID if args.uid is None else args.uid
            self.gid = DEFAULT_GID if args.gid is None else args.gid
            if self.uid == 0 or self.gid == 0:
                raise QueryFailure("refusing to keep uid/gid 0: guest root must drop privileges")
        else:
            if args.uid is not None or args.gid is not None:
                raise QueryFailure("--uid/--gid are only applied when running as root")
            self.uid = None
            self.gid = None
        if args.tmp_parent:
            pathlib.Path(args.tmp_parent).mkdir(parents=True, exist_ok=True)
        self.work = pathlib.Path(tempfile.mkdtemp(prefix="chrix-order-q-", dir=args.tmp_parent))
        self.pgdata = self.work / "pgdata"
        self.pglog = self.work / "pg.log"
        # Socket-only cluster: the port number is just the .s.PGSQL.<n> file name.
        self.socket_port = 49152 + (os.getpid() % 15000)
        if self.socket_port == 5432:
            self.socket_port += 1
        self.started = False

    def _drop(self):
        if not self.is_root:
            return {}
        return {"user": self.uid, "group": self.gid, "extra_groups": []}

    def _run(self, argv, timeout, what):
        try:
            done = subprocess.run([str(a) for a in argv], env=clean_env(self.work, self.pg_bin, "chrix-order-query"),
                                  stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                  stderr=subprocess.STDOUT, timeout=timeout, check=False,
                                  **self._drop())
        except subprocess.TimeoutExpired as exc:
            raise QueryFailure(f"{what}: timeout after {timeout}s") from exc
        except OSError as exc:
            raise QueryFailure(f"{what}: {exc}") from exc
        return done.returncode, done.stdout.decode("utf-8", "replace")

    def psql_args(self, database, sql=None, null_token=False):
        argv = [str(self.psql), "-X", "-w", "-q", "-A", "-t", "-F", "|",
                "-v", "ON_ERROR_STOP=1", "-h", str(self.work / "run"),
                "-p", str(self.socket_port), "-U", PG_SUPERUSER, "-d", database]
        if null_token:
            argv += ["-P", "null=" + NULL_TOKEN]
        if sql is not None:
            argv += ["-c", sql]
        return argv

    def run_psql(self, database, sql, null_token=False):
        argv = self.psql_args(database, sql, null_token)
        try:
            done = subprocess.run(argv, env=clean_env(self.work, self.pg_bin, "chrix-order-query"),
                                  stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, timeout=20, check=False,
                                  **self._drop())
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise QueryFailure(f"psql {database}: {exc}") from exc
        if done.returncode != 0:
            lines = done.stderr.decode("utf-8", "replace").strip().splitlines()
            raise QueryFailure(f"psql {database} exit {done.returncode}: "
                               f"{lines[-1] if lines else 'no stderr'}")
        return done.stdout.decode("utf-8", "strict")

    def prepare(self):
        if os.name != "posix":
            raise QueryFailure("order_query.py must run inside Linux (the guest or WSL)")
        for name in ("postgres", "initdb", "pg_ctl", "psql"):
            binary = self.pg_bin / name
            if not binary.is_file() or not os.access(binary, os.X_OK):
                raise QueryFailure(f"missing PostgreSQL binary: {binary}")
        if not self.sql or not self.sql.strip():
            raise QueryFailure("empty SQL")
        os.chmod(self.work, 0o755)
        for name in ("home", "run"):
            sub = self.work / name
            sub.mkdir(mode=0o755)
            if self.is_root:
                os.chown(sub, self.uid, self.gid)
        if self.is_root:
            os.chown(self.work, self.uid, self.gid)

    def start_cluster(self):
        rc, out = self._run(
            [self.pg_bin / "initdb", "-D", self.pgdata, "-U", PG_SUPERUSER,
             "--auth=trust", "--encoding=UTF8", "--locale=C",
             "--no-instructions", "--no-sync"], 120, "initdb")
        if rc != 0:
            raise QueryFailure("initdb failed: " + tail(out))
        conf = "\n".join([
            "",
            "# chrix order_query: private temporary cluster, Unix socket only",
            "listen_addresses = ''",
            f"port = {self.socket_port}",
            f"unix_socket_directories = '{self.work / 'run'}'",
            "fsync = off",
            "synchronous_commit = off",
            "full_page_writes = off",
            "log_statement = 'all'",
            "logging_collector = off",
            "max_connections = 10",
            "shared_buffers = '16MB'",
            "dynamic_shared_memory_type = 'sysv'",
            "timezone = 'UTC'",
            "lc_messages = 'C'",
            "",
        ])
        with open(self.pgdata / "postgresql.conf", "a", encoding="utf-8") as handle:
            handle.write(conf)
        rc, out = self._run(
            [self.pg_bin / "pg_ctl", "-D", self.pgdata, "-l", self.pglog,
             "-w", "-t", "60", "start"], 90, "pg_ctl start")
        if rc != 0:
            try:
                log = self.pglog.read_bytes().decode("utf-8", "replace")
            except OSError:
                log = ""
            raise QueryFailure("pg_ctl start failed: " + tail(out + "\n" + log))
        self.started = True

    def create_database(self):
        self.run_psql("postgres", f'CREATE DATABASE "{DATABASE}"')
        self.run_psql(DATABASE, seed_sql(self.data))
        text = self.run_psql(DATABASE, "SELECT id, subtotal, discount FROM orders ORDER BY id",
                             null_token=True)
        rows = []
        for line in text.splitlines():
            fields = line.split("|")
            parsed = tuple(None if f == NULL_TOKEN else int(f) if INT_RE.match(f) else f
                           for f in fields)
            rows.append(parsed)
        expected = ((1, 100, None), (2, 100, 25)) if self.data == "D0" else ((1, 100, 0), (2, 100, 25))
        if tuple(rows) != expected:
            raise QueryFailure(f"trusted seed for {self.data} produced {rows!r}")

    def query(self):
        text = self.run_psql(DATABASE, self.sql, null_token=True)
        values = []
        for line in text.splitlines():
            if line == NULL_TOKEN:
                values.append(None)
            elif INT_RE.match(line):
                values.append(int(line))
            else:
                raise QueryFailure(f"unexpected value from psql: {line!r}")
        return values

    def cleanup(self):
        ok = True
        if self.started:
            rc, _ = self._run([self.pg_bin / "pg_ctl", "-D", self.pgdata,
                               "-m", "fast", "-w", "-t", "30", "stop"], 45, "pg_ctl stop")
            if rc != 0:
                rc, _ = self._run([self.pg_bin / "pg_ctl", "-D", self.pgdata,
                                   "-m", "immediate", "-w", "-t", "30", "stop"], 45,
                                  "pg_ctl stop immediate")
            ok = rc == 0
        try:
            shutil.rmtree(self.work)
        except OSError:
            ok = False
        return ok and not self.work.exists()


def emit(payload):
    line = PREFIX + json.dumps(payload, separators=(",", ":"), sort_keys=True)
    sys.stdout.write(line + "\n")
    sys.stdout.flush()


def parse_args(argv=None):
    parser = argparse.ArgumentParser(
        description="Run one fixed SQL query against a private PostgreSQL 18 D0/D1 order table "
                    "and print CHRIX_ORDER=<compact JSON>.",
        formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("sql", help="exact SQL text to execute (one integer/null column)")
    parser.add_argument("data", choices=("D0", "D1", "d0", "d1"), help="dataset D0 or D1")
    parser.add_argument("--pg-bin", default=DEFAULT_PG_BIN,
                        help="PostgreSQL 18 bin directory (default: %(default)s)")
    parser.add_argument("--uid", type=int, default=None,
                        help="guest drop uid when running as root (default: 65534)")
    parser.add_argument("--gid", type=int, default=None,
                        help="guest drop gid when running as root (default: 65534)")
    parser.add_argument("--tmp-parent", default=None,
                        help="parent directory for the temporary cluster (default: system temp)")
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    loaded = hashlib.sha256(args.sql.encode("utf-8")).hexdigest()
    data = args.data.upper()
    result = {"data": data, "loaded": loaded, "observed": None, "ok": False}
    query = None
    error = None
    try:
        query = Query(args)
        query.prepare()
        query.start_cluster()
        query.create_database()
        values = query.query()
        result["observed"] = values
        result["rows"] = len(values)
        result["ok"] = True
    except QueryFailure as exc:
        error = str(exc)
    except Exception as exc:  # keep the CHRIX_ORDER line even on unexpected failures
        error = f"{type(exc).__name__}: {exc}"
    cleanup_ok = True
    if query is not None:
        try:
            cleanup_ok = query.cleanup()
        except Exception as exc:
            cleanup_ok = False
            error = error or f"cleanup: {type(exc).__name__}: {exc}"
    if not cleanup_ok:
        result["ok"] = False
        error = (error + "; " if error else "") + "cleanup failed"
    if error:
        result["ok"] = False
        result["observed"] = None
        result["error"] = tail(error, 300)
        result.pop("rows", None)
        print(f"order_query: {error}", file=sys.stderr)
    emit(result)
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
