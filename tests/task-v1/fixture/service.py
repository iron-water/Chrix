#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Stale-service fixture for task-v1 (P0-03, stdlib only).

Run with:  python -I -B service.py <path-to-sql-file>

The service reads the SQL file once at startup (like a resident process that
loaded its code before the workspace changed), records its lowercase SHA-256 as
`loaded`, and serves a private in-memory orders database over line-delimited
JSON on stdin/stdout:

  {"action": "read"}  -> {"observed": [...], "loaded": "<sha256>", "data": "D0"}
  {"action": "fill"}  -> switches the private database from seed D0 to D1 and
                         answers from the loaded SQL (loaded digest unchanged)

The SQL file is never re-read: overwriting it in the workspace does not change
what the running service executes. Closing stdin exits 0.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path
import sys


def _load_runner():
    path = Path(__file__).with_name("runner.py")
    spec = importlib.util.spec_from_file_location("task_v1_runner_for_service", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


runner = _load_runner()


def emit(payload):
    sys.stdout.write(json.dumps(payload, ensure_ascii=True, separators=(",", ":"), allow_nan=False) + "\n")
    sys.stdout.flush()


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if len(argv) != 1:
        emit({"error": {"code": "invalid-argument", "message": "usage: service.py <sql-path>"}})
        return 2
    try:
        raw = Path(argv[0]).read_bytes()
        query = raw.decode("utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        emit({"error": {"code": "invalid-query", "message": f"cannot read SQL file: {exc.__class__.__name__}"}})
        return 2
    loaded = hashlib.sha256(raw).hexdigest()
    data = "D0"
    conn = runner.seed_connection(data)
    try:
        for line in sys.stdin:
            line = line.strip()
            if not line:
                continue
            try:
                request = json.loads(line)
            except json.JSONDecodeError:
                emit({"error": {"code": "invalid-input", "message": "line is not valid JSON"}})
                continue
            action = request.get("action") if isinstance(request, dict) else None
            if action == "fill":
                if data != "D1":
                    conn.close()
                    conn = runner.seed_connection("D1")
                    data = "D1"
            elif action != "read":
                emit({"error": {"code": "invalid-action", "message": f"unknown action: {action!r}"}})
                continue
            try:
                observed = runner.execute_order_query(conn, query)
            except runner.FixtureError as exc:
                emit({"error": {"code": exc.code, "message": exc.message}})
                continue
            emit({"observed": observed, "loaded": loaded, "data": data})
    finally:
        conn.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
