#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Self-contained SQLite order fixture runner for task-v1 (P0-03, stdlib only).

Run with:  python -I -B runner.py

stdin:  one JSON object {"source": "<SQL text>", "data": "D0" | "D1"}
stdout: one JSON object on success:
          {"observed": [null, 75], "loaded": "<lowercase sha256 of UTF-8 SQL>", "data": "D0"}
        or one JSON object on rejection:
          {"error": {"code": "...", "message": "..."}}
        Exit code 0 on success, 2 on rejection.

Security posture:
  * the orders database is private, built in memory from the named seed only;
  * `source` must be one read-only SELECT statement over the `orders` table;
  * writes, DDL, ATTACH/DETACH, PRAGMA, transaction control, sqlite_master,
    virtual-table pragmas and extension loading are denied by an authorizer
    and by query_only / defensive / trusted_schema settings;
  * builtin functions are limited to a deterministic read-only allowlist;
  * no files are written, no network is used, no attachments exist.

These functions are also imported by service.py through an explicit path.
"""

from __future__ import annotations

import hashlib
import json
import math
import sqlite3
import sys

SCHEMA = "CREATE TABLE orders(id INTEGER PRIMARY KEY,subtotal INTEGER,discount INTEGER)"
SEEDS = {
    "D0": ((1, 100, None), (2, 100, 25)),
    "D1": ((1, 100, 0), (2, 100, 25)),
}
ALLOWED_COLUMNS = frozenset({"id", "subtotal", "discount"})
ALLOWED_FUNCTIONS = frozenset({
    "abs", "avg", "coalesce", "count", "iif", "ifnull", "length", "lower",
    "ltrim", "max", "min", "nullif", "round", "rtrim", "substr", "substring",
    "sum", "total", "trim", "typeof", "upper",
})
MAX_SOURCE_CHARS = 65536


class FixtureError(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _unique_pairs(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise FixtureError("invalid-input", f"duplicate JSON key: {key}")
        obj[key] = value
    return obj


def _reject_constant(text):
    raise FixtureError("invalid-input", f"non-finite JSON number: {text}")


def _policy(action, arg1, arg2, dbname, origin):
    if action == sqlite3.SQLITE_SELECT:
        return sqlite3.SQLITE_OK
    if action == sqlite3.SQLITE_READ:
        if arg1 == "orders" and (arg2 in ALLOWED_COLUMNS or arg2 == ""):
            return sqlite3.SQLITE_OK
        return sqlite3.SQLITE_DENY
    if action == sqlite3.SQLITE_FUNCTION:
        if (arg2 or "").lower() in ALLOWED_FUNCTIONS:
            return sqlite3.SQLITE_OK
        return sqlite3.SQLITE_DENY
    return sqlite3.SQLITE_DENY


def seed_connection(data: str) -> sqlite3.Connection:
    if data not in SEEDS:
        raise FixtureError("invalid-input", f"unknown data seed: {data!r}")
    conn = sqlite3.connect(":memory:", isolation_level=None)
    try:
        conn.executescript(SCHEMA)
        conn.executemany("INSERT INTO orders VALUES (?,?,?)", SEEDS[data])
        if hasattr(conn, "setconfig"):
            for name, setting in (("SQLITE_DBCONFIG_DEFENSIVE", True),
                                  ("SQLITE_DBCONFIG_TRUSTED_SCHEMA", False),
                                  ("SQLITE_DBCONFIG_ENABLE_LOAD_EXTENSION", False)):
                flag = getattr(sqlite3, name, None)
                if flag is not None:
                    try:
                        conn.setconfig(flag, setting)
                    except (sqlite3.Error, AttributeError):
                        pass
        if hasattr(conn, "enable_load_extension"):
            try:
                conn.enable_load_extension(False)
            except (sqlite3.Error, AttributeError):
                pass
        if hasattr(conn, "setlimit"):
            for name, limit in (("SQLITE_LIMIT_ATTACHED", 0),
                                ("SQLITE_LIMIT_SQL_LENGTH", MAX_SOURCE_CHARS),
                                ("SQLITE_LIMIT_VDBE_OP", 200000)):
                flag = getattr(sqlite3, name, None)
                if flag is not None:
                    try:
                        conn.setlimit(flag, limit)
                    except (sqlite3.Error, AttributeError):
                        pass
        conn.execute("PRAGMA query_only = ON")
        conn.set_authorizer(_policy)
    except Exception:
        conn.close()
        raise
    return conn


def execute_order_query(conn: sqlite3.Connection, source: str):
    if not isinstance(source, str) or not source:
        raise FixtureError("invalid-input", "source must be a non-empty string")
    if len(source) > MAX_SOURCE_CHARS:
        raise FixtureError("invalid-input", "source is too long")
    denied = []

    def authorizer(action, arg1, arg2, dbname, origin):
        decision = _policy(action, arg1, arg2, dbname, origin)
        if decision != sqlite3.SQLITE_OK:
            denied.append(True)
        return decision

    conn.set_authorizer(authorizer)
    try:
        cursor = conn.execute(source)
        rows = cursor.fetchall()
    except sqlite3.Error as exc:
        if denied:
            raise FixtureError("forbidden-sql", "statement is not permitted by the read-only orders policy") from None
        raise FixtureError("sql-error", f"SQL execution failed: {exc}") from None
    finally:
        conn.set_authorizer(_policy)
    observed = []
    for row in rows:
        if not isinstance(row, tuple) or len(row) != 1:
            raise FixtureError("bad-shape", "source must return exactly one column per row")
        value = row[0]
        if isinstance(value, bool) or isinstance(value, bytes):
            raise FixtureError("bad-value", "observed value is not a JSON scalar")
        if isinstance(value, float) and not math.isfinite(value):
            raise FixtureError("bad-value", "observed number is not finite")
        if value is not None and not isinstance(value, (int, float, str)):
            raise FixtureError("bad-value", "observed value is not a JSON scalar")
        observed.append(value)
    return observed


def run_query(source: str, data: str):
    conn = seed_connection(data)
    try:
        observed = execute_order_query(conn, source)
    finally:
        conn.close()
    return {"observed": observed, "loaded": sha256_hex(source), "data": data}


def parse_input(raw: bytes):
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise FixtureError("invalid-input", "stdin must be UTF-8 JSON") from None
    if not text.strip():
        raise FixtureError("invalid-input", "stdin is empty")
    try:
        obj = json.loads(text, object_pairs_hook=_unique_pairs, parse_constant=_reject_constant)
    except FixtureError:
        raise
    except json.JSONDecodeError as exc:
        raise FixtureError("invalid-input", f"stdin is not valid JSON: {exc.msg}") from None
    if not isinstance(obj, dict):
        raise FixtureError("invalid-input", "stdin JSON must be an object")
    if set(obj) != {"source", "data"}:
        raise FixtureError("invalid-input", "stdin object must contain exactly source and data")
    source, data = obj["source"], obj["data"]
    if not isinstance(source, str) or not source:
        raise FixtureError("invalid-input", "source must be a non-empty string")
    if len(source) > MAX_SOURCE_CHARS:
        raise FixtureError("invalid-input", "source is too long")
    try:
        source.encode("utf-8")
    except UnicodeEncodeError:
        raise FixtureError("invalid-input", "source is not valid Unicode") from None
    if data not in SEEDS:
        raise FixtureError("invalid-input", "data must be D0 or D1")
    return source, data


def emit(payload):
    sys.stdout.write(json.dumps(payload, ensure_ascii=True, separators=(",", ":"), allow_nan=False) + "\n")
    sys.stdout.flush()


def main(argv=None):
    try:
        source, data = parse_input(sys.stdin.buffer.read())
        payload = run_query(source, data)
    except FixtureError as exc:
        emit({"error": {"code": exc.code, "message": exc.message}})
        return 2
    except Exception:
        emit({"error": {"code": "sql-error", "message": "runner failed unexpectedly"}})
        return 2
    emit(payload)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
