#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""In-guest Python probe for the Chrix WHP runtime test image.

Only the standard library is used, and only modules that the staged stdlib
subset ships (sys, os, json, socket, time, argparse).  HTTP is spoken directly
over a loopback socket so no ssl/urllib closure is needed in the initramfs.

Subcommands:
  fact      GET /healthz, verify guest/token/nonce/port, wait 0.25 s and verify
            CLOCK_MONOTONIC advanced, POST /fact/python, print RT_PROBE=<json>.
  finalize  Merge /facts, the sh fact file and the shell-collected environment
            into one RT_RUNTIME=<json> report and assert every invariant.
"""
import argparse
import json
import os
import socket
import sys
import time


class ProbeError(RuntimeError):
    pass


# The WHP serial console forwards small tty writes fine, but a single tty write
# of more than ~500 bytes stalls the emulated 16550 TX path for good.  The
# report is therefore written straight to COM1 through /dev/port (one byte per
# pwrite at 0x3F8, root + CONFIG_DEVPORT), which uses the polled path and
# delivers arbitrary length output reliably.  If /dev/port is unavailable the
# emitter falls back to small tty chunks with pauses between them.
SERIAL_PORT_PATH = "/dev/port"
SERIAL_PORT_ADDR = 0x3F8
FALLBACK_CHUNK = 200
FALLBACK_PAUSE_S = 0.35


def busy_wait(seconds):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        pass


def emit_serial_line(line):
    """Write one line to COM1 via /dev/port; return False if unavailable."""
    payload = ("\r\n" + line + "\r\n").encode("utf-8")
    try:
        fd = os.open(SERIAL_PORT_PATH, os.O_RDWR)
    except OSError:
        return False
    try:
        for byte in payload:
            os.pwrite(fd, bytes((byte,)), SERIAL_PORT_ADDR)
    except OSError:
        return False
    finally:
        os.close(fd)
    return True


def emit_report(json_text):
    # Let task-init finish relaying the last tty line before we write the port.
    busy_wait(0.2)
    if emit_serial_line("RT_RUNTIME=" + json_text):
        return
    out = sys.stdout
    total = max(1, (len(json_text) + FALLBACK_CHUNK - 1) // FALLBACK_CHUNK)
    for index in range(total):
        part = json_text[index * FALLBACK_CHUNK:(index + 1) * FALLBACK_CHUNK]
        out.write("RT_RUNTIME_CHUNK=%d/%d %s\n" % (index + 1, total, part))
        out.flush()
        if index + 1 < total:
            busy_wait(FALLBACK_PAUSE_S)


def http_call(port, method, path, body=None, timeout=15.0):
    """Minimal HTTP/1.1 client over a loopback TCP socket (Connection: close)."""
    payload = (body or "").encode("utf-8")
    head = "%s %s HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n" % (method, path)
    if body is not None:
        head += "Content-Type: application/json\r\n"
    head += "Content-Length: %d\r\n\r\n" % len(payload)
    with socket.create_connection(("127.0.0.1", int(port)), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall(head.encode("ascii") + payload)
        chunks = []
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                break
            chunks.append(chunk)
    raw = b"".join(chunks)
    sep = raw.find(b"\r\n\r\n")
    if sep < 0:
        raise ProbeError("malformed HTTP response from /%s" % path.lstrip("/"))
    header = raw[:sep].decode("iso-8859-1")
    status_line = header.split("\r\n", 1)[0]
    parts = status_line.split(" ", 2)
    if len(parts) < 2 or not parts[1].isdigit():
        raise ProbeError("bad HTTP status line: %r" % status_line)
    return int(parts[1]), raw[sep + 4:].decode("utf-8")


def dumps(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))


def check_health(health, guest, token, nonce, port):
    """Return a list of failed health checks (empty when all match)."""
    bad = []
    if health.get("ok") is not True:
        bad.append("ok")
    if health.get("service") != "rt-http":
        bad.append("service")
    if not health.get("version"):
        bad.append("version")
    if not health.get("build"):
        bad.append("build")
    if health.get("guest") != guest:
        bad.append("guest")
    if health.get("token") != token:
        bad.append("token")
    if health.get("nonce") != nonce:
        bad.append("nonce")
    if health.get("port") != int(port):
        bad.append("port")
    if health.get("addr") != "127.0.0.1":
        bad.append("addr")
    return bad


def cmd_fact(args):
    guest, token, nonce, port = args.guest, args.token, args.nonce, int(args.port)
    status, text = http_call(port, "GET", "/healthz")
    if status != 200:
        print("RT_ERROR=python:healthz-status-%d" % status)
        return 1
    health = json.loads(text)
    bad = check_health(health, guest, token, nonce, port)
    if bad:
        print("RT_ERROR=python:health-" + ",".join(bad))
        return 1

    mono_before = int(health["mono_ms"])
    t0 = time.monotonic()
    time.sleep(0.25)
    t1 = time.monotonic()
    status, text = http_call(port, "GET", "/clock")
    if status != 200:
        print("RT_ERROR=python:clock-status-%d" % status)
        return 1
    clock = json.loads(text)
    mono_after = int(clock["mono_ms"])
    delta_ms = mono_after - mono_before
    local_ms = round((t1 - t0) * 1000.0, 1)

    fact = {
        "component": "python",
        "guest": guest,
        "token": token,
        "nonce": nonce,
        "python": "%d.%d.%d" % sys.version_info[:3],
        "version": sys.version.split()[0],
        "implementation": sys.implementation.name,
        "platform": sys.platform,
        "machine": os.uname().machine,
        "pid": os.getpid(),
        "cpus": os.cpu_count(),
        "clockDeltaMs": delta_ms,
        "clockMonoBeforeMs": mono_before,
        "clockMonoAfterMs": mono_after,
        "sleepLocalMs": local_ms,
        "httpStatus": 200,
    }
    status, text = http_call(port, "POST", "/fact/python", dumps(fact))
    try:
        reply = json.loads(text)
    except ValueError:
        reply = {}
    if status != 200 or reply.get("accepted") is not True or reply.get("guest") != guest:
        print("RT_ERROR=python:post-%d" % status)
        return 1

    bad = []
    if delta_ms < 150:
        bad.append("clockDeltaMs=%d" % delta_ms)
    if local_ms < 150.0:
        bad.append("sleepLocalMs=%s" % local_ms)
    if not fact["python"]:
        bad.append("python-version")
    if fact["cpus"] is None or fact["cpus"] < 1:
        bad.append("cpus")
    if bad:
        print("RT_ERROR=python:" + ",".join(bad))
        return 1
    line = "RT_PROBE=" + dumps(fact)
    if len(line) > 360:
        print("RT_ERROR=python:line-too-long-%d" % len(line))
        return 1
    print(line, flush=True)
    return 0


def read_env(path):
    env = {}
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            line = line.rstrip("\r\n")
            if not line:
                continue
            key, sep, value = line.partition("=")
            if sep:
                env[key] = value
    return env


def cmd_finalize(args):
    guest, token, nonce, port = args.guest, args.token, args.nonce, int(args.port)
    failures = []

    def need(cond, message):
        if not cond:
            failures.append(message)

    env = read_env(args.env)

    for name in ("python", "dotnet", "node", "bash", "sh", "payload"):
        rc = env.get("rc_" + name)
        need(rc == "0", "probe %s exit %s" % (name, rc))

    status, text = http_call(port, "GET", "/facts")
    need(status == 200, "facts status %d" % status)
    facts = json.loads(text) if status == 200 else {}
    need(facts.get("guest") == guest, "facts guest")
    need(facts.get("token") == token, "facts token")
    need(facts.get("nonce") == nonce, "facts nonce")
    need(facts.get("port") == port, "facts port")
    ledger = facts.get("facts") if isinstance(facts.get("facts"), dict) else {}
    for comp in ("dotnet", "node", "python", "bash"):
        need(isinstance(ledger.get(comp), dict), "ledger missing %s" % comp)
    for comp, item in sorted(ledger.items()):
        need(isinstance(item, dict) and item.get("guest") == guest and
             item.get("token") == token and item.get("nonce") == nonce,
             "ledger %s markers" % comp)
    need(facts.get("count") == len(ledger), "ledger count")
    need(len(ledger) == 4, "ledger size %d" % len(ledger))

    sh_fact = {}
    try:
        with open(args.sh_fact, "r", encoding="utf-8") as handle:
            sh_fact = json.load(handle)
    except (OSError, ValueError) as exc:
        failures.append("sh fact: %s" % exc)
    need(sh_fact.get("component") == "sh", "sh component")
    need(sh_fact.get("guest") == guest, "sh guest")
    need(sh_fact.get("bashVarUnset") is True, "sh not-bash")
    need(sh_fact.get("arith") == 42, "sh arith")

    status, text = http_call(port, "GET", "/healthz")
    health = json.loads(text) if status == 200 else {}
    need(status == 200, "health status %d" % status)
    for item in check_health(health, guest, token, nonce, port):
        need(False, "health %s" % item)

    status, text = http_call(port, "GET", "/clock")
    clock = json.loads(text) if status == 200 else {}
    need(status == 200, "clock status %d" % status)
    need(isinstance(clock.get("mono_ms"), int) and clock["mono_ms"] > 0, "clock mono_ms")
    need(isinstance(clock.get("boot_ms"), int) and clock["boot_ms"] > 0, "clock boot_ms")
    # The VMM feeds the guest RTC (this WHP VMM reports 2021-01-02); only a
    # plausible wall-clock range is asserted, monotonic advance is proven below.
    need(isinstance(clock.get("real_s"), int) and 1577836800 <= clock["real_s"] < 4102444800,
         "clock real_s %r" % clock.get("real_s"))
    need(clock.get("boot_ms", 0) >= clock.get("mono_ms", 0) - 5, "clock boot>=mono")

    def as_int(key, default=-1):
        try:
            return int(str(env.get(key, "")).strip())
        except ValueError:
            return default

    def as_float(key, default=0.0):
        try:
            return float(str(env.get(key, "")).strip())
        except ValueError:
            return default

    cpus = as_int("cpus")
    uptime_start = as_float("uptime_start_s")
    uptime_end = as_float("uptime_end_s")
    memtotal_kb = as_int("memtotal_kb")
    memfree_kb = as_int("memfree_kb")
    memavail_kb = as_int("memavail_kb")

    need(cpus >= 1, "cpu count %d" % cpus)
    need(uptime_end > uptime_start, "uptime advance %.3f -> %.3f" % (uptime_start, uptime_end))
    need(uptime_start > 0.0, "uptime start")
    need(memtotal_kb > 0, "memtotal %d" % memtotal_kb)

    dotnet = ledger.get("dotnet", {}) if isinstance(ledger.get("dotnet"), dict) else {}
    node = ledger.get("node", {}) if isinstance(ledger.get("node"), dict) else {}
    py = ledger.get("python", {}) if isinstance(ledger.get("python"), dict) else {}
    bash = ledger.get("bash", {}) if isinstance(ledger.get("bash"), dict) else {}

    need(dotnet.get("procCount") == cpus, "dotnet cpu %r != %d" % (dotnet.get("procCount"), cpus))
    need(node.get("cpus") == cpus, "node cpu %r != %d" % (node.get("cpus"), cpus))
    need(py.get("cpus") == cpus, "python cpu %r != %d" % (py.get("cpus"), cpus))
    need(isinstance(py.get("clockDeltaMs"), int) and py["clockDeltaMs"] >= 150,
         "python clockDeltaMs %r" % py.get("clockDeltaMs"))
    need(isinstance(py.get("sleepLocalMs"), (int, float)) and py["sleepLocalMs"] >= 150.0,
         "python sleepLocalMs %r" % py.get("sleepLocalMs"))

    for name, fact, key in (("dotnet", dotnet, "runtime"), ("node", node, "node"),
                            ("python", py, "python"), ("bash", bash, "bash")):
        value = fact.get(key)
        need(isinstance(value, str) and len(value) > 0, "%s version" % name)

    versions = {
        "dotnet": dotnet.get("runtime"),
        "dotnetFramework": dotnet.get("framework"),
        "node": node.get("node"),
        "nodeV8": node.get("v8"),
        "python": py.get("python"),
        "pythonImplementation": py.get("implementation"),
        "bash": bash.get("bash"),
        "sh": sh_fact.get("shell"),
        "rtHttp": health.get("version"),
    }

    report = {
        "schema": "chrix.whp-runtime.guest.v1",
        "guest": guest,
        "token": token,
        "nonce": nonce,
        "port": port,
        "markers": {"id": guest, "token": token, "nonce": nonce},
        "service": {
            "name": health.get("service"),
            "version": health.get("version"),
            "build": health.get("build"),
            "pid": health.get("pid"),
            "addr": health.get("addr"),
            "port": health.get("port"),
            "monoMs": health.get("mono_ms"),
            "realS": health.get("real_s"),
            "monoResNs": health.get("mono_res_ns"),
        },
        "kernel": {
            "release": env.get("osrelease"),
            "version": env.get("kernel"),
            "cmdline": env.get("cmdline"),
        },
        "cpu": {
            "count": cpus,
            "online": env.get("online"),
            "model": env.get("model"),
            "seenBy": {
                "dotnet": dotnet.get("procCount"),
                "node": node.get("cpus"),
                "python": py.get("cpus"),
            },
        },
        "memory": {"totalKb": memtotal_kb, "freeKb": memfree_kb, "availKb": memavail_kb},
        "clock": {
            "uptimeStartS": uptime_start,
            "uptimeEndS": uptime_end,
            "monoMs": clock.get("mono_ms"),
            "bootMs": clock.get("boot_ms"),
            "realS": clock.get("real_s"),
            "realMs": clock.get("real_ms"),
            "monoResNs": clock.get("mono_res_ns"),
            "pythonSleepDeltaMs": py.get("clockDeltaMs"),
            "pythonSleepLocalMs": py.get("sleepLocalMs"),
        },
        "versions": versions,
        "probes": {name: as_int("rc_" + name)
                   for name in ("python", "dotnet", "node", "bash", "sh", "payload")},
        "facts": {
            "dotnet": dotnet,
            "node": node,
            "python": py,
            "bash": bash,
            "sh": sh_fact,
        },
        "handover": {
            "state": "ok" if not failures else "failed",
            "guest": guest,
            "bootId": nonce,
            "servicePid": health.get("pid"),
            "ledgerCount": facts.get("count"),
            "uptimeStartS": uptime_start,
            "uptimeEndS": uptime_end,
            "failures": failures,
            "note": "self-contained: markers, per-runtime facts, clock, port and CPU are in this record",
        },
    }
    report_text = dumps(report)
    emit_report(report_text)
    if failures:
        print("RT_ERROR=finalize:" + ";".join(failures[:6])[:300], flush=True)
        return 1
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(prog="probe.py")
    sub = parser.add_subparsers(dest="command", required=True)

    fact = sub.add_parser("fact")
    fact.add_argument("--port", required=True)
    fact.add_argument("--guest", required=True)
    fact.add_argument("--token", required=True)
    fact.add_argument("--nonce", required=True)
    fact.set_defaults(func=cmd_fact)

    fin = sub.add_parser("finalize")
    fin.add_argument("--port", required=True)
    fin.add_argument("--guest", required=True)
    fin.add_argument("--token", required=True)
    fin.add_argument("--nonce", required=True)
    fin.add_argument("--env", required=True)
    fin.add_argument("--sh-fact", required=True)
    fin.set_defaults(func=cmd_finalize)

    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except ProbeError as exc:
        print("RT_ERROR=python:%s" % str(exc)[:280])
        return 1
    except Exception as exc:  # noqa: BLE001 - report, never leak a traceback
        print("RT_ERROR=python:%s:%s" % (type(exc).__name__, str(exc)[:240]))
        return 1


if __name__ == "__main__":
    sys.exit(main())
