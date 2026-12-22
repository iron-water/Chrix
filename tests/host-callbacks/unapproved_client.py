#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Unapproved host-process probe for tests/host-callbacks/run.py.

Spawned as a separate Python process (different PID) from the approved driver
so the daemon's GetNamedPipeClientProcessId identifies this process. Its
hostCommands.poll/reply calls must be rejected with NotFound (-32004) and must
not consume or complete the approved handler's callback.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "sdk" / "python"))

import chrix  # noqa: E402


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--pipe", required=True)
    parser.add_argument("--machine", required=True)
    parser.add_argument("--grant", required=True)
    parser.add_argument("--mode", choices=("poll", "reply"), required=True)
    parser.add_argument("--expected-id", default=None)
    parser.add_argument("--timeout-ms", type=int, default=200)
    parser.add_argument("--call-id", default="")
    parser.add_argument("--exit", type=int, default=0)
    parser.add_argument("--stdout-hex", default="")
    parser.add_argument("--stderr-hex", default="")
    args = parser.parse_args(argv)

    client = chrix.MachineClient.connect(args.pipe, timeout=30.0, connect_timeout=10.0)
    try:
        if args.mode == "poll":
            result, data = client.host_commands_poll(
                args.machine,
                args.grant,
                timeout_ms=args.timeout_ms,
                expected_id=args.expected_id,
                timeout=30.0,
            )
            print(json.dumps({"ok": True, "result": result, "dataHex": data.hex()}, ensure_ascii=False))
        else:
            result = client.host_commands_reply(
                args.machine,
                args.call_id,
                args.exit,
                stdout=bytes.fromhex(args.stdout_hex),
                stderr=bytes.fromhex(args.stderr_hex),
                expected_id=args.expected_id,
                timeout=30.0,
            )
            print(json.dumps({"ok": True, "result": result}, ensure_ascii=False))
    except chrix.ChrixError as exc:
        print(
            json.dumps(
                {
                    "ok": False,
                    "type": type(exc).__name__,
                    "code": getattr(exc, "code", None),
                    "message": str(exc),
                },
                ensure_ascii=False,
            )
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
