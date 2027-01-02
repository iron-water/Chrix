#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# WSL Ubuntu 26.04 reference self-test for the WHP P1-03/P1-08 order case.
#
# It runs five targeted checks and never touches the host PostgreSQL cluster,
# port 5432 or any real business database:
#
#   1. the independent case with the host python3 + /usr/lib/postgresql/18/bin
#      while poisoned PG* variables try to point at a different server;
#   2. staging the minimal initramfs tree (stage_initramfs.py);
#   3. the same case end-to-end using ONLY the staged python and staged
#      PostgreSQL binaries (staged loader/library path, no host PG install);
#   4. the single-command order_query.py interface: NUL-separated /task/argv
#      tokens, six SQL x D0/D1 combinations, CHRIX_ORDER=<compact JSON>, the
#      sha256 loaded field, the error path and (when permitted) a network
#      namespace with no interfaces at all;
#   5. the guest-root privilege drop (uid/gid 65534), when root or
#      passwordless sudo is available, otherwise reported as SKIP.
#
# Usage (from a WSL-visible checkout):
#   bash tests/whp/workloads/wsl-selftest.sh
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
repo=$(cd "$here/../../.." && pwd)
pg_bin=${CHRIX_PG_BIN:-/usr/lib/postgresql/18/bin}
python_bin=${CHRIX_PYTHON:-/usr/bin/python3}
workloads="$repo/guest/workloads"
service="$workloads/order_http.py"
query="$workloads/order_query.py"
tester="$here/pg_order_case.py"
stage_script="$here/stage_initramfs.py"

if [[ ! -x "$pg_bin/initdb" || ! -x "$pg_bin/postgres" ]]; then
    echo "SKIP: PostgreSQL 18 binaries not found under $pg_bin" >&2
    exit 77
fi
if [[ ! -x "$python_bin" ]]; then
    echo "SKIP: python3 not found at $python_bin" >&2
    exit 77
fi

tmp=$(mktemp -d "${TMPDIR:-/tmp}/chrix-whp-selftest.XXXXXXXX")
cleanup() { rm -rf "$tmp"; }
trap cleanup EXIT
mkdir -p "$tmp/home"

# These must be ignored by every child: the tester builds its own environment.
poison=(PGHOST=/nonexistent PGPORT=5432 PGPASSWORD=must-not-be-used PGUSER=postgres PGDATABASE=postgres)

echo "== 1/5 reference case (unprivileged; poisoned PG* env must be ignored)"
env -i PATH=/usr/bin:/bin:/usr/sbin:/sbin HOME="$tmp/home" LANG=C LC_ALL=C "${poison[@]}" \
    "$python_bin" -B "$tester" --service "$service" --pg-bin "$pg_bin" --out "$tmp/case.json"

echo "== 2/5 stage minimal initramfs tree"
"$python_bin" -B "$stage_script" --out "$tmp/stage" --workloads "$workloads" \
    --tester "$tester" --pg-bin "$pg_bin"

echo "== 3/5 staged tree end-to-end (staged python + staged postgres only)"
stage="$tmp/stage"
libpath="$stage/usr/lib/x86_64-linux-gnu:$stage/usr/lib/postgresql/18/lib"
stage_python=$(ls "$stage/usr/bin"/python3.* | head -1)
env -i PATH=/usr/bin:/bin HOME="$tmp/home" LANG=C LC_ALL=C "${poison[@]}" \
    LD_LIBRARY_PATH="$libpath" \
    "$stage_python" -B "$stage/opt/chrix-workloads/pg_order_case.py" \
    --service "$stage/opt/chrix-workloads/order_http.py" \
    --pg-bin "$stage/usr/lib/postgresql/18/bin" --out "$tmp/staged-case.json"

echo "== 4/5 order_query single-command interface (NUL-separated /task/argv)"
"$python_bin" - "$python_bin" "$query" "$stage_python" "$stage/opt/chrix-workloads/order_query.py" <<'PY'
import hashlib
import json
import os
import subprocess
import sys
import tempfile

python_bin, query, stage_python, staged_query = sys.argv[1:5]
SQL = {
    "baseline": "SELECT subtotal - discount FROM orders ORDER BY id",
    "a": "SELECT subtotal - COALESCE(discount,0) FROM orders ORDER BY id",
    "b": "SELECT CAST(subtotal - discount AS INTEGER) FROM orders ORDER BY id",
}
EXPECT = {
    ("baseline", "D0"): [None, 75], ("baseline", "D1"): [100, 75],
    ("a", "D0"): [100, 75], ("a", "D1"): [100, 75],
    ("b", "D0"): [None, 75], ("b", "D1"): [100, 75],
}


def via_nul_argv(tokens):
    """Pack tokens exactly like the guest task's /task/argv (NUL separated,
    trailing NUL) and execute the argv[0] with the remaining tokens."""
    with tempfile.TemporaryDirectory(prefix="chrix-argv-") as tmp:
        path = os.path.join(tmp, "argv")
        with open(path, "wb") as handle:
            handle.write(b"\0".join(t.encode("utf-8") for t in tokens) + b"\0")
        raw = open(path, "rb").read()
    parts = raw.split(b"\0")
    assert parts[-1] == b"", "trailing NUL required"
    argv = [p.decode("utf-8") for p in parts[:-1]]
    assert argv == tokens, (argv, tokens)
    return subprocess.run(argv, capture_output=True, text=True, timeout=150)


def check(proc, expect_data, sql, expected):
    lines = [l for l in proc.stdout.splitlines() if l.startswith("CHRIX_ORDER=")]
    assert len(lines) == 1, (lines, proc.stdout[:300], proc.stderr[-300:])
    payload = json.loads(lines[0][len("CHRIX_ORDER="):])
    assert proc.returncode == 0, (proc.returncode, payload, proc.stderr[-300:])
    assert payload["data"] == expect_data
    assert payload["loaded"] == hashlib.sha256(sql.encode("utf-8")).hexdigest()
    assert payload["observed"] == expected, (payload, expected)
    assert payload["ok"] is True and payload["rows"] == 2
    compact = "CHRIX_ORDER=" + json.dumps(payload, separators=(",", ":"), sort_keys=True)
    assert lines[0] == compact, lines[0]
    return payload


# Host python3 + host PostgreSQL: all six cells through NUL-separated argv.
for variant, sql in SQL.items():
    for data in ("D0", "D1"):
        check(via_nul_argv([python_bin, "-B", query, sql, data]), data, sql, EXPECT[(variant, data)])
print("  six NUL-argv cells ok")

# Error path: one CHRIX_ORDER line, ok=false, non-zero exit.
bad = subprocess.run([python_bin, "-B", query, "SELECT missing_column FROM orders ORDER BY id", "D0"],
                     capture_output=True, text=True, timeout=150)
lines = [l for l in bad.stdout.splitlines() if l.startswith("CHRIX_ORDER=")]
assert len(lines) == 1 and bad.returncode != 0
payload = json.loads(lines[0][len("CHRIX_ORDER="):])
assert payload["ok"] is False and payload["observed"] is None and payload.get("error")
print("  error path ok")

# Staged python + staged PostgreSQL + staged order_query.py (staged tree only).
out = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(staged_query))))
libpath = f"{out}/usr/lib/x86_64-linux-gnu:{out}/usr/lib/postgresql/18/lib"
env = {"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C", "LD_LIBRARY_PATH": libpath}
p = subprocess.run([stage_python, "-B", staged_query, SQL["b"], "D0"], env=env,
                   capture_output=True, text=True, timeout=150)
check(p, "D0", SQL["b"], EXPECT[("b", "D0")])
print("  staged tree order_query ok")

# No-network namespace: no interfaces at all (lo down); Unix socket only.
try:
    probe = subprocess.run(["sudo", "-n", "unshare", "-n", python_bin, "-B", query, SQL["a"], "D0"],
                           capture_output=True, text=True, timeout=150)
except OSError:
    probe = None
if probe is not None and probe.returncode == 0:
    check(probe, "D0", SQL["a"], EXPECT[("a", "D0")])
    print("  no-network namespace ok")
else:
    print("  SKIP no-network namespace (sudo unshare -n not permitted here)")
PY

echo "== 5/5 guest-root privilege drop (uid/gid 65534)"
if [[ "$(id -u)" == 0 ]]; then
    env -i PATH=/usr/bin:/bin:/usr/sbin:/sbin HOME="$tmp/home" LANG=C LC_ALL=C "${poison[@]}" \
        "$python_bin" -B "$tester" --service "$service" --pg-bin "$pg_bin" --out "$tmp/root-case.json"
    "$python_bin" -B "$workloads/privdrop.py" --uid 65534 --gid 65534 -- id -u
    echo "root-case.json: dropped" >"$tmp/root-mode.txt"
elif command -v sudo >/dev/null 2>&1 && sudo -n true 2>/dev/null; then
    sudo -n env -i PATH=/usr/bin:/bin:/usr/sbin:/sbin HOME="$tmp/home" LANG=C LC_ALL=C "${poison[@]}" \
        "$python_bin" -B "$tester" --service "$service" --pg-bin "$pg_bin" --out "$tmp/root-case.json"
    sudo -n "$python_bin" -B "$workloads/privdrop.py" --uid 65534 --gid 65534 -- id -u
    echo "root-case.json: dropped" >"$tmp/root-mode.txt"
    # order_query single-command path as guest root, dropping to 65534
    sudo -n env -i PATH=/usr/bin:/bin:/usr/sbin:/sbin HOME="$tmp/home" LANG=C LC_ALL=C \
        "${poison[@]}" "$python_bin" -B "$query" \
        "SELECT subtotal - COALESCE(discount,0) FROM orders ORDER BY id" D0 \
        >"$tmp/root-query.out"
    grep -q '^CHRIX_ORDER={"data":"D0",' "$tmp/root-query.out"
    grep -q '"observed":\[100,75\]' "$tmp/root-query.out"
    echo "root order_query ok"
else
    echo "SKIP: not root and passwordless sudo is unavailable; root drop path not exercised here"
fi

echo "== reports"
"$python_bin" - "$tmp" <<'PY'
import json
import pathlib
import sys

tmp = pathlib.Path(sys.argv[1])
for name in ("case.json", "staged-case.json", "root-case.json"):
    path = tmp / name
    if not path.exists():
        continue
    report = json.loads(path.read_bytes())
    assert report["ok"] is True, name
    env = report["environment"]
    print(f"{name}: ok=True euid={env['euid']} rootDrop={env['rootDrop']} "
          f"servicePort={env['servicePort']} dbPort={env['databasePort']}")
    print("  summary:", json.dumps(report["summary"], sort_keys=True))
if (tmp / "root-mode.txt").exists():
    print("root drop exercised: workload services/postgres ran as uid/gid 65534")
PY
echo "WSL SELFTEST PASS"
