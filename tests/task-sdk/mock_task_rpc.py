#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Shared mock for the Chrix task RPC SDK suites (stdlib only).

Every client launches ``<prefix> task rpc``. This script checks that trailing
argv, reads one UTF-8 JSON request from stdin (until EOF), and writes the
scripted stdout envelope selected by ``MOCK_TASK_SCENARIO``. It never echoes
the raw CHRIX_TASK_TOKEN value: the echo scenario reports only its SHA-256,
length and whether it leaked into argv/stdin.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
import time

MALFORMED = {
    "not-json": (b"hello world", 2),
    "truncated": (b'{"ok":true,"result":{"a":1', 0),
    "trailing": (b'{"ok":true,"result":{}}{"ok":true,"result":{}}', 0),
    "array": (b"[]", 0),
    "scalar": (b"42", 0),
    "null": (b"null", 0),
    "string": (b'"ok"', 0),
    "ok-missing": (b'{"result":{}}', 0),
    "ok-string": (b'{"ok":"true","result":{}}', 0),
    "ok-number": (b'{"ok":1,"result":{}}', 0),
    "result-missing": (b'{"ok":true}', 0),
    "result-array": (b'{"ok":true,"result":[]}', 0),
    "result-null": (b'{"ok":true,"result":null}', 0),
    "result-string": (b'{"ok":true,"result":"x"}', 0),
    "error-missing": (b'{"ok":false}', 0),
    "error-null": (b'{"ok":false,"error":null}', 0),
    "error-string": (b'{"ok":false,"error":"x"}', 0),
    "error-code-missing": (b'{"ok":false,"error":{"message":"x"}}', 0),
    "error-code-number": (b'{"ok":false,"error":{"code":42,"message":"x"}}', 0),
    "error-code-empty": (b'{"ok":false,"error":{"code":"","message":"x"}}', 0),
    "error-message-missing": (b'{"ok":false,"error":{"code":"x"}}', 0),
    "error-message-number": (b'{"ok":false,"error":{"code":"x","message":5}}', 0),
    "error-message-empty": (b'{"ok":false,"error":{"code":"x","message":""}}', 0),
    "both": (b'{"ok":true,"result":{},"error":{"code":"x","message":"y"}}', 0),
    "error-with-result": (b'{"ok":false,"result":{},"error":{"code":"x","message":"y"}}', 0),
    "invalid-utf8": (b'{"ok":true,"result":{"text":"\xff\xfe"}}', 0),
    "truncated-utf8": (b'{"ok":true,"result":{"t":"\xe4\xb8', 0),
    "nan": (b'{"ok":true,"result":{"n":NaN}}', 0),
}


def _write(data: bytes) -> None:
    sys.stdout.buffer.write(data)
    sys.stdout.buffer.flush()


def _json(value: object) -> bytes:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def _parse_request(raw: bytes):
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if text.startswith("\ufeff"):
        text = text[1:]
    try:
        req = json.loads(text)
    except ValueError:
        return None
    if type(req) is not dict or set(req.keys()) != {"method", "params"}:
        return None
    if not isinstance(req["method"], str) or not isinstance(req["params"], dict):
        return None
    return req


def _invalid_request() -> int:
    _write(_json({"ok": False, "error": {
        "code": "invalid_request",
        "message": "request must be a single JSON object {method,params}",
    }}))
    return 0


def main() -> int:
    if sys.argv[1:] != ["task", "rpc"]:
        sys.stderr.write("mock_task_rpc: argv must end with exactly 'task rpc', got %r\n" % (sys.argv[1:],))
        sys.stderr.flush()
        return 64

    calls_file = os.environ.get("MOCK_TASK_CALLS_FILE")
    if calls_file:
        with open(calls_file, "a", encoding="utf-8") as handle:
            handle.write(f"{os.getpid()}\n")
    pid_file = os.environ.get("MOCK_TASK_PID_FILE")
    if pid_file:
        with open(pid_file, "w", encoding="utf-8") as handle:
            handle.write(str(os.getpid()))

    scenario = os.environ.get("MOCK_TASK_SCENARIO", "echo")
    token = os.environ.get("CHRIX_TASK_TOKEN") or ""

    if scenario == "hang":
        time.sleep(float(os.environ.get("MOCK_TASK_SLEEP", "30")))
        return 0

    raw = sys.stdin.buffer.read()

    if scenario == "no-read":
        sys.stderr.write("mock: exited without reading stdin\n")
        sys.stderr.flush()
        return 3
    if scenario == "empty":
        return 0
    if scenario == "empty-exit-3":
        sys.stderr.write("boom\n")
        sys.stderr.flush()
        return 3
    if scenario == "stderr-token":
        sys.stderr.write(f"fatal: token={token} was rejected\n")
        sys.stderr.flush()
        return 7
    if scenario in MALFORMED:
        data, code = MALFORMED[scenario]
        _write(data)
        return code
    if scenario == "slow":
        time.sleep(float(os.environ.get("MOCK_TASK_SLEEP", "30")))
        _write(_json({"ok": True, "result": {"slow": True}}))
        return 0
    if scenario == "error":
        _write(_json({"ok": False, "error": {
            "code": "conflict",
            "message": "task is already released",
            "data": {"task": "t-1"},
        }}))
        return 1
    if scenario == "error-token":
        _write(_json({"ok": False, "error": {
            "code": "denied",
            "message": f"rejected token {token}",
        }}))
        return 0
    if scenario == "ok-nonzero-exit":
        _write(_json({"ok": True, "result": {"exit": 3}}))
        return 3
    if scenario == "ok-extra":
        _write(_json({"ok": True, "result": {"x": 1}, "error": None, "extra": True}))
        return 0
    if scenario == "error-result-null":
        _write(_json({"ok": False, "result": None, "error": {"code": "busy", "message": "try later"}}))
        return 0
    if scenario == "bom-ok":
        _write(b"\xef\xbb\xbf" + _json({"ok": True, "result": {"bom": True}}))
        return 0
    if scenario == "padded-ok":
        _write(b"\r\n\t " + _json({"ok": True, "result": {"padded": True}}) + b" \n")
        return 0

    req = _parse_request(raw)
    if req is None:
        return _invalid_request()

    if scenario == "echo":
        result = {
            "method": req["method"],
            "params": req["params"],
            "paramsKeys": list(req["params"].keys()),
            "requestTopKeys": sorted(req.keys()),
            "argv": sys.argv[1:],
            "tokenSha256": hashlib.sha256(token.encode("utf-8")).hexdigest() if token else None,
            "tokenLength": len(token),
            "home": os.environ.get("CHRIX_HOME"),
            "cwd": os.getcwd(),
            "requestBytes": len(raw),
            "requestContainsToken": bool(token) and token.encode("utf-8") in raw,
            "argvContainsToken": bool(token) and any(token in arg for arg in sys.argv),
        }
        _write(_json({"ok": True, "result": result}))
        return 0
    if scenario == "split-utf8":
        payload = _json({"ok": True, "result": {"text": "中文🙂", "method": req["method"]}})
        for index in range(len(payload)):
            sys.stdout.buffer.write(payload[index:index + 1])
            sys.stdout.buffer.flush()
            if index % 7 == 0:
                time.sleep(0.001)
        return 0
    if scenario == "size":
        size = int(os.environ.get("MOCK_TASK_SIZE", "65536"))
        _write(_json({"ok": True, "result": {"blob": "x" * size, "size": size}}))
        return 0
    return _invalid_request()


if __name__ == "__main__":
    raise SystemExit(main())
