#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Run the Python, Node and .NET task SDK suites and compare their dumps.

Each suite exercises the same mock `chrix task rpc` process through its own
client and writes a deterministic dump: the canonical camelCase requests
echoed back by the mock, plus the normalized outcome of every scripted
response. This runner checks every dump against vectors.json and that all
three languages agree.
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
VECTORS = json.loads((HERE / "vectors.json").read_text(encoding="utf-8"))


def run(label, cmd):
    print(f"== {label} ==", flush=True)
    proc = subprocess.run(cmd, cwd=str(ROOT))
    if proc.returncode != 0:
        raise SystemExit(f"{label} failed with exit code {proc.returncode}")


def compare(dumps):
    expected_requests = VECTORS["requests"]
    expected_outcomes = dict(VECTORS["outcomes"])
    for scenario in VECTORS["malformed"]:
        expected_outcomes[scenario] = {"kind": "protocol"}

    if not dumps:
        raise SystemExit("no language dumps were produced")
    for lang, dump in sorted(dumps.items()):
        requests = dump["requests"]
        got = [{"method": r["method"], "params": r["params"]} for r in requests]
        if got != expected_requests:
            raise SystemExit(f"{lang}: canonical requests mismatch")
        for request, expected in zip(requests, expected_requests):
            if request["paramsKeys"] != list(expected["params"].keys()):
                raise SystemExit(f"{lang}: paramsKeys mismatch for {expected['method']}")
            if request["argv"] != ["task", "rpc"]:
                raise SystemExit(f"{lang}: argv mismatch")
            if request["requestTopKeys"] != ["method", "params"]:
                raise SystemExit(f"{lang}: request top-level keys mismatch")
            if request["requestContainsToken"] is not False or request["argvContainsToken"] is not False:
                raise SystemExit(f"{lang}: token leaked into request or argv")
        outcomes = dump["outcomes"]
        if set(outcomes) != set(expected_outcomes):
            missing = sorted(set(expected_outcomes) - set(outcomes))
            extra = sorted(set(outcomes) - set(expected_outcomes))
            raise SystemExit(f"{lang}: outcome set mismatch (missing={missing}, extra={extra})")
        for scenario, expected in expected_outcomes.items():
            if outcomes[scenario] != expected:
                raise SystemExit(
                    f"{lang}: outcome {scenario} expected {expected!r}, got {outcomes[scenario]!r}"
                )

    langs = sorted(dumps)
    reference = dumps[langs[0]]
    for lang in langs[1:]:
        for key in ("requests", "outcomes"):
            if dumps[lang][key] != reference[key]:
                raise SystemExit(f"{lang}: {key} differ from {langs[0]}")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", help="forward --cli <prefix> to each language suite for a real CLI query")
    parser.add_argument("--no-dotnet", action="store_true", help="skip the .NET suite")
    parser.add_argument("--no-node", action="store_true", help="skip the Node suite")
    args = parser.parse_args(argv)

    cli = ["--cli", args.cli] if args.cli else []
    dumps = {}
    with tempfile.TemporaryDirectory(prefix="chrix-task-interop-") as tmp:
        work = Path(tmp)

        py_dump = work / "python.json"
        run("python task SDK", [sys.executable, "-B", "-u", str(HERE / "python_tasks.py"), "--dump", str(py_dump), *cli])
        dumps["python"] = json.loads(py_dump.read_text(encoding="utf-8"))

        node = shutil.which("node")
        if args.no_node:
            print("SKIP node suite (--no-node)")
        elif not node:
            print("SKIP node suite (node not on PATH)")
        else:
            js_dump = work / "node.json"
            run("node task SDK", [node, str(HERE / "node_tasks.mjs"), "--dump", str(js_dump), *cli])
            dumps["node"] = json.loads(js_dump.read_text(encoding="utf-8"))

        if args.no_dotnet:
            print("SKIP dotnet suite (--no-dotnet)")
        elif not shutil.which("dotnet"):
            print("SKIP dotnet suite (dotnet not on PATH)")
        else:
            project = HERE / "dotnet" / "Chrix.TaskSdk.Tests.csproj"
            run("dotnet build", ["dotnet", "build", str(project), "-c", "Release", "--nologo", "-v", "q"])
            dll = HERE / "dotnet" / "bin" / "Release" / "net11.0" / "Chrix.TaskSdk.Tests.dll"
            dotnet_dump = work / "dotnet.json"
            run("dotnet task SDK", ["dotnet", str(dll), "--dump", str(dotnet_dump), *cli])
            dumps["dotnet"] = json.loads(dotnet_dump.read_text(encoding="utf-8"))

    compare(dumps)
    outcome_count = len(dumps[sorted(dumps)[0]]["outcomes"])
    print(
        f"PASS interop: {', '.join(sorted(dumps))} agree on "
        f"{len(VECTORS['requests'])} requests and {outcome_count} outcomes"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
