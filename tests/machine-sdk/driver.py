#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Python SDK driver for the unified Machine API v1 SDK parity acceptance.

Executes the shared seed/operations/assertions in ``tests/machine-sdk/scenario.json``
through ``sdk/python/chrix.py`` and prints one normalized observation JSON object on
stdout. Target selection (fake/real pipe), assertion checking, cross-SDK parity and
the shared-machine cross-SDK phase live in ``tests/machine-sdk/run.py``.

Roles:
  full      own machine ``msdk-<label>-<run-id>``, two control connections, all steps
  owner     create/start/populate the shared machine ``--name`` and leave it running
  observer  observe the shared machine ``--name`` (optionally ``--cleanup``)
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import threading
import time
import traceback
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / "sdk" / "python"))

from chrix import (  # noqa: E402
    Cancelled,
    ChrixError,
    MachineClient,
    NotFoundError,
    RpcError,
)

HEX32 = re.compile(r"^[0-9a-f]{32}$")
DECIMAL = re.compile(r"^[0-9]+$")


def is_hex32(value):
    return isinstance(value, str) and bool(HEX32.match(value)) and value != "0" * 32


def is_decimal(value):
    return isinstance(value, str) and bool(DECIMAL.match(value))


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


def payload_bytes(seed):
    n = int(seed["payloadBytes"])
    text = seed["payloadSeed"]
    blocks = []
    for k in range((n + 31) // 32):
        blocks.append(hashlib.sha256(f"{text}:{k}".encode("utf-8")).digest())
    return b"".join(blocks)[:n]


def err_code(exc):
    return exc.code if isinstance(exc, RpcError) else None


def substitute_params(params, machine):
    out = {}
    for key, value in params.items():
        if key == "name" and isinstance(value, str) and value.startswith("$machine"):
            out[key] = machine + value[len("$machine"):]
        else:
            out[key] = value
    return out


class Driver:
    def __init__(self, args, scenario):
        self.args = args
        self.scenario = scenario
        self.seed = scenario["seed"]
        self.payload = payload_bytes(self.seed)
        self.payload_sha = sha256_hex(self.payload)
        self.pipe = args.pipe
        self.label = args.label
        self.run_id = args.run_id
        self.machine = args.name or f"{self.seed['machinePrefix']}-{self.label}-{self.run_id}"
        self.client_a = None
        self.client_b = None
        self.instance_id = None
        self.capabilities = frozenset()
        self.a_notifications = 0
        self.a_notification_lock = threading.Lock()
        self.steps = {}

    # -- connection / streams ------------------------------------------------
    def connect(self):
        return MachineClient.connect(self.pipe, timeout=60.0, connect_timeout=10.0)

    def _count_a_notification(self, method, _params):
        if method == "events.item":
            with self.a_notification_lock:
                self.a_notifications += 1

    def _open(self, client, direction):
        opened = client.open_stream(direction, timeout=float(self.seed["ioTimeoutSeconds"]), connect_timeout=15.0)
        return opened.stream_id, opened.stream

    def _start_reader(self, stream):
        box = bytearray()
        errors = []

        def reader():
            try:
                while True:
                    chunk = stream.read_some(65536, float(self.seed["ioTimeoutSeconds"]))
                    if not chunk:
                        break
                    box.extend(chunk)
            except BaseException as exc:  # noqa: BLE001 - surfaced to the caller
                errors.append(exc)

        thread = threading.Thread(target=reader, daemon=True)
        thread.start()
        return box, errors, thread

    def _finish_reader(self, thread, errors, box):
        thread.join(float(self.seed["ioTimeoutSeconds"]))
        if thread.is_alive():
            raise RuntimeError("download stream reader did not finish")
        if errors:
            raise errors[0]
        return bytes(box)

    def _start_writer(self, stream, data):
        errors = []

        def writer():
            try:
                if data:
                    stream.write(data)
            except BaseException as exc:  # noqa: BLE001 - surfaced to the caller
                errors.append(exc)
            finally:
                try:
                    stream.close()
                except Exception:
                    pass

        thread = threading.Thread(target=writer, daemon=True)
        thread.start()
        return errors, thread

    def _finish_writer(self, thread, errors):
        thread.join(float(self.seed["ioTimeoutSeconds"]))
        if thread.is_alive():
            raise RuntimeError("upload stream writer did not finish")
        if errors:
            raise errors[0]

    @staticmethod
    def _close_stream(stream):
        try:
            stream.close()
        except Exception:
            pass

    def _capture_code(self, fn):
        try:
            fn()
            return 0
        except RpcError as exc:
            return exc.code
        except ChrixError:
            return None

    def _exec_echo(self, client):
        stream_id, stream = self._open(client, "download")
        box, errors, reader = self._start_reader(stream)
        try:
            result = client.call(
                "exec.run",
                {
                    "name": self.machine,
                    "argv": ["/bin/echo", self.seed["echoText"]],
                    "stdout": stream_id,
                },
                timeout=float(self.seed["ioTimeoutSeconds"]),
            )
            data = self._finish_reader(reader, errors, box)
        finally:
            self._close_stream(stream)
            reader.join(5.0)
        if not isinstance(result, dict):
            raise RuntimeError("exec.run result must be an object")
        return result, data

    def _fs_write(self, client):
        stream_id, stream = self._open(client, "upload")
        write_errors, writer = self._start_writer(stream, self.payload)
        try:
            written = client.call(
                "fs.write",
                {
                    "name": self.machine,
                    "path": self.seed["filePath"],
                    "streamId": stream_id,
                    "overwrite": True,
                    "expectedBytes": len(self.payload),
                },
                timeout=float(self.seed["ioTimeoutSeconds"]),
            )
            self._finish_writer(writer, write_errors)
        finally:
            self._close_stream(stream)
            writer.join(5.0)
        if not isinstance(written, dict):
            raise RuntimeError("fs.write result must be an object")
        return written

    def _fs_read(self, client):
        stream_id, stream = self._open(client, "download")
        box, errors, reader = self._start_reader(stream)
        try:
            read_result = client.call(
                "fs.read",
                {"name": self.machine, "path": self.seed["filePath"], "streamId": stream_id},
                timeout=float(self.seed["ioTimeoutSeconds"]),
            )
            data = self._finish_reader(reader, errors, box)
        finally:
            self._close_stream(stream)
            reader.join(5.0)
        if not isinstance(read_result, dict):
            raise RuntimeError("fs.read result must be an object")
        return read_result, data

    # -- full-scenario steps -------------------------------------------------
    def step_handshake(self):
        self.client_a = self.connect()
        self.client_a.add_notification_handler(self._count_a_notification)
        caps = sorted(self.client_a.capabilities)
        self.capabilities = self.client_a.capabilities
        repeat = self.client_a.call("initialize", {"major": 1}, timeout=30.0)
        repeat_caps = repeat.get("capabilities") if isinstance(repeat, dict) else None
        return {
            "major": repeat.get("major") if isinstance(repeat, dict) else None,
            "capabilities": caps,
            "capabilitiesUnique": len(caps) == len(set(caps)),
            "capabilitiesStrings": all(isinstance(cap, str) and cap for cap in caps),
            "repeatInitializeSame": isinstance(repeat_caps, list) and sorted(repeat_caps) == caps,
            "pipeMatch": self.client_a.pipe_name == self.pipe,
        }

    def step_create(self):
        m = self.client_a.call("machine.create", {"name": self.machine}, timeout=30.0)
        self.instance_id = m.get("instanceId")
        cpus = m.get("cpus")
        ram = m.get("ramMiB")
        return {
            "nameMatch": m.get("name") == self.machine,
            "state": m.get("state"),
            "instanceIdShape": is_hex32(m.get("instanceId")),
            "arch": m.get("arch"),
            "archValid": m.get("arch") in ("amd64", "arm64"),
            "cpus": cpus,
            "cpusPositive": isinstance(cpus, int) and not isinstance(cpus, bool) and cpus >= 1,
            "ramMiB": ram,
            "ramPositive": isinstance(ram, int) and not isinstance(ram, bool) and ram >= 1,
            "image": m.get("image"),
            "imageNonEmpty": isinstance(m.get("image"), str) and len(m.get("image")) > 0,
            "live": m.get("live"),
            "liveBool": isinstance(m.get("live"), bool),
        }

    def step_create_duplicate(self):
        code = self._capture_code(
            lambda: self.client_a.call("machine.create", {"name": self.machine}, timeout=30.0)
        )
        return {"errorCode": code}

    def step_observe_second_client(self):
        self.client_b = self.connect()
        got = self.client_b.call("machine.get", {"name": self.machine}, timeout=30.0)
        listed = self.client_b.call("machine.list", {}, timeout=30.0)
        machines = listed.get("machines") if isinstance(listed, dict) else None
        names = [m.get("name") for m in machines if isinstance(m, dict)] if isinstance(machines, list) else []
        return {
            "state": got.get("state"),
            "instanceIdMatch": got.get("instanceId") == self.instance_id,
            "listed": self.machine in names,
            "listIsArray": isinstance(machines, list),
        }

    def step_expected_id_stale(self):
        stale = "f" * 32 if self.instance_id != "f" * 32 else "e" * 32
        stale_code = self._capture_code(
            lambda: self.client_a.call(
                "machine.start", {"name": self.machine, "expectedId": stale}, timeout=30.0
            )
        )
        after = self.client_b.call("machine.get", {"name": self.machine}, timeout=30.0)
        started = self.client_a.call(
            "machine.start", {"name": self.machine, "expectedId": self.instance_id}, timeout=30.0
        )
        return {
            "staleErrorCode": stale_code,
            "stateAfterStale": after.get("state"),
            "startedState": started.get("state"),
            "instanceIdMatch": started.get("instanceId") == self.instance_id,
        }

    def step_exec_echo_stream(self):
        stream_id, stream = self._open(self.client_a, "download")
        box, errors, reader = self._start_reader(stream)
        try:
            result = self.client_a.call(
                "exec.run",
                {
                    "name": self.machine,
                    "argv": ["/bin/echo", self.seed["echoText"]],
                    "stdout": stream_id,
                },
                timeout=float(self.seed["ioTimeoutSeconds"]),
            )
            data = self._finish_reader(reader, errors, box)
        finally:
            self._close_stream(stream)
            reader.join(5.0)
        return {
            "exit": result.get("exit") if isinstance(result, dict) else None,
            "stdoutText": data.decode("utf-8", "replace"),
            "stdoutBytes": len(data),
            "streamEof": True,
        }

    def step_exec_cat_stream(self):
        up_id, up_stream = self._open(self.client_a, "upload")
        down_id, down_stream = self._open(self.client_a, "download")
        box, errors, reader = self._start_reader(down_stream)
        write_errors, writer = self._start_writer(up_stream, self.payload)
        try:
            result = self.client_a.call(
                "exec.run",
                {
                    "name": self.machine,
                    "argv": ["/bin/cat"],
                    "stdin": up_id,
                    "stdout": down_id,
                },
                timeout=float(self.seed["ioTimeoutSeconds"]),
            )
            data = self._finish_reader(reader, errors, box)
            self._finish_writer(writer, write_errors)
        finally:
            self._close_stream(up_stream)
            self._close_stream(down_stream)
            writer.join(5.0)
            reader.join(5.0)
        return {
            "exit": result.get("exit") if isinstance(result, dict) else None,
            "bytesIn": len(self.payload),
            "bytesOut": len(data),
            "sha256": sha256_hex(data),
            "streamEof": True,
        }

    def step_exec_stderr_stream(self):
        out_id, out_stream = self._open(self.client_a, "download")
        err_id, err_stream = self._open(self.client_a, "download")
        out_box, out_errors, out_reader = self._start_reader(out_stream)
        err_box, err_errors, err_reader = self._start_reader(err_stream)
        try:
            result = self.client_a.call(
                "exec.run",
                {
                    "name": self.machine,
                    "argv": ["/bin/sh", "-c", "printf out; printf err >&2"],
                    "stdout": out_id,
                    "stderr": err_id,
                },
                timeout=float(self.seed["ioTimeoutSeconds"]),
            )
            out_data = self._finish_reader(out_reader, out_errors, out_box)
            err_data = self._finish_reader(err_reader, err_errors, err_box)
        finally:
            self._close_stream(out_stream)
            self._close_stream(err_stream)
            out_reader.join(5.0)
            err_reader.join(5.0)
        return {
            "exit": result.get("exit") if isinstance(result, dict) else None,
            "stdoutText": out_data.decode("utf-8", "replace"),
            "stderrText": err_data.decode("utf-8", "replace"),
            "stdoutEof": True,
            "stderrEof": True,
        }

    def step_fs_roundtrip(self):
        written = self._fs_write(self.client_a)
        stat = self.client_a.call(
            "fs.stat", {"name": self.machine, "path": self.seed["filePath"]}, timeout=30.0
        )
        read_result, data = self._fs_read(self.client_a)
        return {
            "bytesWritten": written.get("bytesWritten"),
            "statKind": stat.get("kind"),
            "statSizeBytes": stat.get("sizeBytes"),
            "bytesRead": read_result.get("bytesRead"),
            "bytesOut": len(data),
            "sha256": sha256_hex(data),
            "streamEof": True,
        }

    def step_errors_surface(self):
        a = self.client_a
        return {
            "unknownMethod": self._capture_code(lambda: a.call("zz.noSuchMethod", {}, timeout=30.0)),
            "unknownMachine": self._capture_code(
                lambda: a.call("machine.get", {"name": "zz-no-such-machine"}, timeout=30.0)
            ),
            "missingRequired": self._capture_code(lambda: a.call("machine.create", {}, timeout=30.0)),
            "extraParam": self._capture_code(
                lambda: a.call("machine.get", {"name": self.machine, "zzUnknown": 1}, timeout=30.0)
            ),
        }

    def step_events_observe(self):
        b = self.client_b
        notifications = []
        lock = threading.Lock()

        def handler(method, params):
            if method == "events.item" and isinstance(params, dict):
                with lock:
                    notifications.append(params)

        b.add_notification_handler(handler)
        sub = b.call("events.subscribe", {"name": self.machine}, timeout=30.0)
        sub_id = sub.get("subscriptionId")
        head = sub.get("head") if isinstance(sub.get("head"), dict) else {}
        stopped = self.client_a.call("machine.stop", {"name": self.machine}, timeout=30.0)
        found = None
        deadline = time.monotonic() + float(self.seed["eventWaitSeconds"])
        while time.monotonic() < deadline and found is None:
            with lock:
                for params in notifications:
                    item = params.get("item")
                    if (
                        isinstance(item, dict)
                        and item.get("kind") == "machine.stopped"
                        and item.get("name") == self.machine
                    ):
                        found = params
                        break
            if found is None:
                time.sleep(0.02)
        time.sleep(0.15)
        with self.a_notification_lock:
            other = self.a_notifications
        unsubscribe = b.call("events.unsubscribe", {"subscriptionId": sub_id}, timeout=30.0)
        again_code = self._capture_code(
            lambda: b.call("events.unsubscribe", {"subscriptionId": sub_id}, timeout=30.0)
        )
        item = found.get("item") if found else {}
        return {
            "subscriptionShape": is_hex32(sub_id),
            "headSeqDecimal": is_decimal(head.get("seq")),
            "headEpochShape": is_hex32(head.get("epoch")),
            "notified": found is not None,
            "notifiedKind": item.get("kind") if isinstance(item, dict) else None,
            "notifiedNameMatch": isinstance(item, dict) and item.get("name") == self.machine,
            "subscriptionMatch": found is not None and found.get("subscriptionId") == sub_id,
            "otherClientNotifications": other,
            "unsubscribeEmpty": isinstance(unsubscribe, dict) and len(unsubscribe) == 0,
            "unsubscribeAgainCode": again_code,
            "stopState": stopped.get("state"),
        }

    def step_start_again(self):
        started = self.client_a.call("machine.start", {"name": self.machine}, timeout=30.0)
        return {
            "state": started.get("state"),
            "instanceIdMatch": started.get("instanceId") == self.instance_id,
        }

    def step_cancel_cross(self):
        a, b = self.client_a, self.client_b
        exec_id = f"msdk-xcan-{self.run_id}"
        box = {}

        def runner():
            try:
                box["result"] = a.call(
                    "exec.run",
                    {
                        "name": self.machine,
                        "argv": ["/bin/sleep", str(self.seed["cancelSleepSeconds"])],
                        "executionId": exec_id,
                    },
                    timeout=float(self.seed["cancelSleepSeconds"]) + 30.0,
                )
            except BaseException as exc:  # noqa: BLE001 - reported below
                box["error"] = exc

        thread = threading.Thread(target=runner, daemon=True)
        thread.start()
        cancelled = None
        deadline = time.monotonic() + float(self.seed["cancelPollSeconds"])
        while time.monotonic() < deadline:
            try:
                ack = b.call("exec.cancel", {"name": self.machine, "executionId": exec_id}, timeout=10.0)
                cancelled = bool(ack.get("cancelled")) if isinstance(ack, dict) else None
                break
            except NotFoundError:
                time.sleep(0.02)
        thread.join(float(self.seed["cancelSleepSeconds"]) + 20.0)
        result = box.get("result")
        error = box.get("error")
        exit_code = result.get("exit") if isinstance(result, dict) else None
        after = b.call("exec.cancel", {"name": self.machine, "executionId": exec_id}, timeout=10.0)
        unknown_code = self._capture_code(
            lambda: b.call(
                "exec.cancel", {"name": self.machine, "executionId": "zz-no-such-exec"}, timeout=10.0
            )
        )
        got = a.call("machine.get", {"name": self.machine}, timeout=30.0)
        return {
            "cancelAck": cancelled,
            "exit": exit_code,
            "exitSignalRange": isinstance(exit_code, int) and 128 < exit_code <= 255,
            "runFailed": error is not None,
            "cancelAfterCompletion": after.get("cancelled") if isinstance(after, dict) else None,
            "cancelUnknownCode": unknown_code,
            "usableAfter": got.get("state"),
        }

    def step_cancel_local(self):
        a = self.client_a
        exec_id = f"msdk-lcan-{self.run_id}"
        cancel_event = threading.Event()
        box = {}

        def runner():
            try:
                box["result"] = a.call(
                    "exec.run",
                    {
                        "name": self.machine,
                        "argv": ["/bin/sleep", str(self.seed["cancelSleepSeconds"])],
                        "timeoutMs": int(self.seed["cancelLocalTimeoutMs"]),
                        "executionId": exec_id,
                    },
                    cancel=cancel_event,
                    timeout=float(self.seed["cancelSleepSeconds"]) + 30.0,
                )
            except BaseException as exc:  # noqa: BLE001 - classified below
                box["error"] = exc

        thread = threading.Thread(target=runner, daemon=True)
        thread.start()
        time.sleep(float(self.seed["cancelLocalDelayMs"]) / 1000.0)
        cancel_event.set()
        thread.join(10.0)
        local_cancelled = isinstance(box.get("error"), Cancelled)
        listed = a.call("machine.list", {}, timeout=float(self.seed["ioTimeoutSeconds"]))
        machines = listed.get("machines") if isinstance(listed, dict) else None
        return {
            "localCancelled": local_cancelled,
            "usableAfter": isinstance(machines, list),
        }

    def step_capability_gates(self):
        gates = {}
        all_ok = True
        expected = self.scenario["gateExpectation"]["missingErrorCode"]
        for gate in self.scenario["gates"]:
            gid = gate["id"]
            requires = gate["requires"]
            if requires in self.capabilities:
                gates[gid] = {"declared": True}
            else:
                params = substitute_params(gate["params"], self.machine)
                code = self._capture_code(
                    lambda m=gate["method"], p=params: self.client_a.call(m, p, timeout=30.0)
                )
                gates[gid] = {"declared": False, "errorCode": code}
                if code != expected:
                    all_ok = False
        return {"gates": gates, "allGatesMatchCapabilities": all_ok}

    def step_cleanup(self):
        a, b = self.client_a, self.client_b
        stop_state = None
        try:
            stopped = a.call("machine.stop", {"name": self.machine}, timeout=30.0)
            stop_state = stopped.get("state") if isinstance(stopped, dict) else None
        except ChrixError:
            stop_state = None
        deleted = False
        try:
            res = a.call(
                "machine.delete",
                {"name": self.machine, "expectedId": self.instance_id},
                timeout=30.0,
            )
            deleted = isinstance(res, dict) and res.get("deleted") is True
        except ChrixError:
            deleted = False
        get_code = self._capture_code(
            lambda: a.call("machine.get", {"name": self.machine}, timeout=30.0)
        )
        listed_after = None
        list_ok = False
        if b is not None:
            try:
                listed = b.call("machine.list", {}, timeout=30.0)
                machines = listed.get("machines") if isinstance(listed, dict) else None
                list_ok = isinstance(machines, list)
                names = [m.get("name") for m in machines if isinstance(m, dict)] if list_ok else []
                listed_after = self.machine in names
            except ChrixError:
                listed_after = None
        for client in (b, a):
            if client is not None:
                try:
                    client.close()
                except Exception:
                    pass
        return {
            "stopState": stop_state,
            "deleted": deleted,
            "getAfterDeleteCode": get_code,
            "listedAfterDelete": listed_after,
            "listOk": list_ok,
            "closed": True,
        }

    # -- full role -----------------------------------------------------------
    def run_full(self):
        for step in self.scenario["steps"]:
            sid = step["id"]
            requires = step.get("requires")
            if sid != "handshake" and requires and requires not in self.capabilities:
                self.steps[sid] = {"status": "skip", "missing": requires}
                continue
            fn = getattr(self, f"step_{sid}", None)
            if fn is None:
                raise RuntimeError(f"no handler for scenario step {sid!r}")
            try:
                obs = fn()
                obs.setdefault("status", "ok")
            except Exception as exc:  # noqa: BLE001 - recorded for run.py
                obs = {
                    "status": "error",
                    "error": {
                        "type": type(exc).__name__,
                        "code": err_code(exc),
                        "message": str(exc)[:500],
                    },
                }
            self.steps[sid] = obs
        for client in (self.client_b, self.client_a):
            if client is not None:
                try:
                    client.close()
                except Exception:
                    pass
        return {
            "sdk": "python",
            "role": "full",
            "label": self.label,
            "pipe": self.pipe,
            "runId": self.run_id,
            "machine": self.machine,
            "capabilities": sorted(self.capabilities),
            "steps": self.steps,
        }

    # -- owner / observer roles ---------------------------------------------
    def run_owner(self):
        client = self.connect()
        try:
            caps = sorted(client.capabilities)
            created = client.call("machine.create", {"name": self.machine}, timeout=30.0)
            started = client.call("machine.start", {"name": self.machine}, timeout=30.0)
            _echo_result, echo_data = self._exec_echo(client)
            fs_written = False
            payload_sha = None
            if "guestFs" in client.capabilities:
                written = self._fs_write(client)
                fs_written = written.get("bytesWritten") == len(self.payload)
                payload_sha = self.payload_sha
            return {
                "sdk": "python",
                "role": "owner",
                "name": self.machine,
                "capabilities": caps,
                "instanceId": created.get("instanceId"),
                "state": started.get("state"),
                "echoText": echo_data.decode("utf-8", "replace"),
                "fsWritten": fs_written,
                "payloadSha256": payload_sha,
                "filePath": self.seed["filePath"],
            }
        finally:
            try:
                client.close()
            except Exception:
                pass

    def run_observer(self):
        client = self.connect()
        try:
            caps = sorted(client.capabilities)
            got = client.call("machine.get", {"name": self.machine}, timeout=30.0)
            listed = client.call("machine.list", {}, timeout=30.0)
            machines = listed.get("machines") if isinstance(listed, dict) else None
            names = [m.get("name") for m in machines if isinstance(m, dict)] if isinstance(machines, list) else []
            _echo_result, echo_data = self._exec_echo(client)
            fs_status = "skip"
            fs_sha = None
            fs_match = None
            if "guestFs" in client.capabilities:
                _read_result, data = self._fs_read(client)
                fs_status = "ok"
                fs_sha = sha256_hex(data)
                fs_match = fs_sha == self.seed["payloadSha256"]
            instance = got.get("instanceId")
            obs = {
                "sdk": "python",
                "role": "observer",
                "name": self.machine,
                "capabilities": caps,
                "state": got.get("state"),
                "instanceId": instance,
                "instanceIdMatch": (instance == self.args.expect_instance) if self.args.expect_instance else None,
                "listed": self.machine in names,
                "echoText": echo_data.decode("utf-8", "replace"),
                "fsStatus": fs_status,
                "fsSha256": fs_sha,
                "fsShaMatches": fs_match,
                "cleanup": None,
            }
            if self.args.cleanup:
                stop_state = client.call("machine.stop", {"name": self.machine}, timeout=30.0).get("state")
                deleted = client.call(
                    "machine.delete", {"name": self.machine, "expectedId": instance}, timeout=30.0
                )
                get_code = self._capture_code(
                    lambda: client.call("machine.get", {"name": self.machine}, timeout=30.0)
                )
                listed2 = client.call("machine.list", {}, timeout=30.0)
                machines2 = listed2.get("machines") if isinstance(listed2, dict) else None
                names2 = [m.get("name") for m in machines2 if isinstance(m, dict)] if isinstance(machines2, list) else []
                obs["cleanup"] = {
                    "stopState": stop_state,
                    "deleted": isinstance(deleted, dict) and deleted.get("deleted") is True,
                    "getAfterDeleteCode": get_code,
                    "listedAfterDelete": self.machine in names2,
                }
            return obs
        finally:
            try:
                client.close()
            except Exception:
                pass


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pipe", required=True)
    parser.add_argument("--role", choices=("full", "owner", "observer"), default="full")
    parser.add_argument("--label", default="python")
    parser.add_argument("--run-id", default="local")
    parser.add_argument("--name", default=None)
    parser.add_argument("--expect-instance", default=None)
    parser.add_argument("--cleanup", action="store_true")
    parser.add_argument("--scenario", default=str(HERE / "scenario.json"))
    args = parser.parse_args(argv)
    try:
        scenario = json.loads(Path(args.scenario).read_text(encoding="utf-8"))
        driver = Driver(args, scenario)
        if args.role == "full":
            out = driver.run_full()
        elif args.role == "owner":
            out = driver.run_owner()
        else:
            out = driver.run_observer()
        print(json.dumps(out, ensure_ascii=False))
        return 0
    except Exception as exc:  # noqa: BLE001 - reported to run.py as fatal
        print(
            json.dumps(
                {
                    "sdk": "python",
                    "role": args.role,
                    "fatal": f"{type(exc).__name__}: {exc}",
                    "traceback": traceback.format_exc()[-2000:],
                },
                ensure_ascii=False,
            )
        )
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
