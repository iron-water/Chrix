#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Zero-dependency fake Machine API v1 server (Windows named pipe, JSON-RPC 2.0).

Reads api/machine-v1/openrpc.json at runtime: method names, parameter and
result schemas, error codes, capabilities and transport facts all come from the
contract file.  Semantics are simulated in memory (no real machines, no guest);
the fake exists so clients can be developed against the contract before chrixd
exists, and so the contract tests can prove both sides agree.

Wire (from the contract's x-chrix-transport / board ruling):
  * Windows named pipe, byte mode, CurrentUserOnly-equivalent DACL
  * frame = uint32 LE length + UTF-8 JSON payload, max 262144 bytes
  * JSON-RPC 2.0, by-name params, no batch
  * initialize {major:1} -> {major:1, capabilities:[...]}; repeating major 1
    returns the same result; other majors -> -32002
  * stream.open -> {streamId, pipeName}; raw single-use pipe bound to the
    opening control connection, connect before the operation, upload ends with
    client EOF, download ends with server EOF
  * events.item notifications are delivered as {"jsonrpc":"2.0","method":
    "events.item","params":{subscriptionId,item}} with no id

Usage:
  python fake_server.py --pipe chrix-test-abc [--openrpc PATH]
      [--capabilities all|none|a,b,c] [--stream-ttl-ms 30000] [--log PATH]

Default capabilities = every capability the contract mentions (x-chrix-capabilities
plus names referenced by x-chrix-requires / x-chrix-capability-conditions).
A documented capability's declared `requires` must also be listed (startup error
otherwise).
"""

from __future__ import annotations

import argparse
import ipaddress
import itertools
import json
import os
import secrets
import shlex
import sys
import threading
import time
import traceback
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import pipewin  # noqa: E402
from machinespec import (  # noqa: E402
    JSONRPC_INTERNAL_ERROR,
    JSONRPC_INVALID_PARAMS,
    JSONRPC_INVALID_REQUEST,
    JSONRPC_METHOD_NOT_FOUND,
    JSONRPC_PARSE_ERROR,
    MACHINE_CONFLICT,
    MACHINE_NOT_FOUND,
    MACHINE_NOT_INITIALIZED,
    MACHINE_UNSUPPORTED,
    MACHINE_UNSUPPORTED_VERSION,
    STANDARD_ERRORS,
    load_spec,
)

DEFAULT_OPENRPC = HERE.parents[1] / "api" / "machine-v1" / "openrpc.json"

# Simulated machine defaults (contract says omitted fields resolve to server
# defaults; only the resolved record is normative).
DEFAULT_ARCH = "amd64"
DEFAULT_CPUS = 2
DEFAULT_RAM_MIB = 1024
DEFAULT_IMAGE = "alpine"
DEFAULT_STREAM_TTL_MS = 30000
MAX_OPEN_STREAMS_PER_CONNECTION = 64
MAX_SUBSCRIPTIONS_PER_CONNECTION = 4
MAX_SUBSCRIPTIONS_PER_DAEMON = 64
COMPLETED_EXECUTION_HISTORY = 256
JOURNAL_LIMIT = 4096
JOURNAL_BYTES_LIMIT = 8 * 1024 * 1024
DEFAULT_RETENTION_SECONDS = 3600
DEFAULT_EVENT_LIMIT = 32
DEFAULT_PAGE_LIMIT = 64

IMAGES = [
    {"image": "alpine", "arch": "amd64", "label": "Alpine Linux", "description": "Small baseline image", "default": True},
    {"image": "alpine", "arch": "arm64", "label": "Alpine Linux (arm64)", "default": False},
    {"image": "ubuntu", "arch": "amd64", "label": "Ubuntu 24.04", "default": False},
]


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def opaque_id() -> str:
    return secrets.token_hex(16)  # 32 hex chars, EventOpaqueId / grantRef shape


class RpcError(Exception):
    def __init__(self, code: int, message: str | None = None, data=None):
        self.code = code
        self.message = message or STANDARD_ERRORS.get(code, "error")
        self.data = data
        super().__init__(f"{code}: {self.message}")


class Stream:
    """One single-use raw pipe reservation bound to its control connection."""

    def __init__(self, server: "Server", stream_id: str, direction: str, pipe_name: str, owner: "Connection", ttl_ms: int):
        self.server = server
        self.stream_id = stream_id
        self.direction = direction
        self.pipe_name = pipe_name
        self.owner = owner
        self.created_at = time.monotonic()
        self.expires_at = self.created_at + ttl_ms / 1000.0
        self.pipe_server = pipewin.PipeServer(pipe_name)
        self.handle: pipewin.PipeHandle | None = None
        self.connected = threading.Event()
        self.attached = False
        self.closed = False
        self._accept_thread = threading.Thread(target=self._accept_loop, name=f"stream-{stream_id}", daemon=True)
        self._accept_thread.start()

    def _accept_loop(self) -> None:
        try:
            while not self.closed:
                remaining = self.expires_at - time.monotonic()
                if remaining <= 0:
                    self.server.expire_stream(self)
                    return
                handle = self.pipe_server.accept(min(remaining, 0.2))
                if handle is None:
                    continue
                with self.server.lock:
                    if self.closed or self.handle is not None:
                        handle.close()
                        return
                    self.handle = handle
                    self.attached = True
                self.connected.set()
                return
        except Exception as exc:  # noqa: BLE001
            self.server.log(f"stream {self.stream_id} accept loop failed: {exc}")
            self.server.expire_stream(self)

    def shutdown(self) -> None:
        with self.server.lock:
            self.closed = True
        try:
            self.pipe_server.close()
        except Exception:
            pass
        handle = self.handle
        self.handle = None
        if handle is not None:
            try:
                handle.close()
            except Exception:
                pass


class Execution:
    def __init__(self, machine: str, execution_id: str, task_id: str | None = None):
        self.machine = machine
        self.execution_id = execution_id
        self.task_id = task_id
        self.cancel = threading.Event()
        self.done = threading.Event()
        self.exit_code: int | None = None
        self.signal_value: int | None = None


class Subscription:
    def __init__(self, sub_id: str, conn: "Connection", name: str | None, kinds: set[str] | None, last_seq: int):
        self.sub_id = sub_id
        self.conn = conn
        self.name = name
        self.kinds = kinds
        self.last_seq = last_seq
        self.ready = False
        self.pending: list[dict] = []

    def matches(self, item: dict) -> bool:
        if self.name is not None and item.get("name") != self.name:
            return False
        if self.kinds is not None and item["kind"] not in self.kinds:
            return False
        return True


class Connection:
    def __init__(self, server: "Server", pipe: pipewin.PipeHandle, cid: int):
        self.server = server
        self.pipe = pipe
        self.cid = cid
        self.initialized = False
        self.capabilities: list[str] | None = None
        self.write_lock = threading.Lock()
        self.streams: set[str] = set()
        self.subscriptions: set[str] = set()
        self.deferred: list = []
        self.closed = False

    def defer(self, fn) -> None:
        """Queue work that must run only after the current response is written."""
        self.deferred.append(fn)

    def run_deferred(self) -> None:
        while self.deferred:
            fn = self.deferred.pop(0)
            try:
                fn()
            except Exception:  # noqa: BLE001
                pass

    # -- output --
    def send(self, obj: dict, timeout: float = 5.0) -> None:
        payload = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        with self.write_lock:
            pipewin.send_frame(self.pipe, payload, timeout=timeout)

    def send_error(self, req_id, code: int, message: str | None = None, data=None) -> None:
        err: dict = {"code": code, "message": message or STANDARD_ERRORS.get(code, "error")}
        if data is not None:
            err["data"] = data
        self.send({"jsonrpc": "2.0", "id": req_id, "error": err})

    def send_notification(self, method: str, params: dict) -> None:
        self.send({"jsonrpc": "2.0", "method": method, "params": params})

    # -- input loop --
    def run(self) -> None:
        reader = pipewin.FrameReader()
        try:
            while not self.closed and not self.server.stopping.is_set():
                try:
                    chunk = self.pipe.read_some(65536, timeout=0.25)
                except pipewin.PipeTimeout:
                    continue
                except (pipewin.PipeError, OSError):
                    break
                if not chunk:
                    if reader.pending():
                        self.server.log(f"conn#{self.cid}: peer closed mid-frame ({reader.pending()} bytes pending)")
                    break
                reader.feed(chunk)
                while True:
                    try:
                        payload = reader.pop()
                    except pipewin.FrameError as exc:
                        self.server.log(f"conn#{self.cid}: framing violation ({exc}); closing connection")
                        return
                    if payload is None:
                        break
                    self.handle_payload(payload)
        except Exception:  # noqa: BLE001
            self.server.log(f"conn#{self.cid}: handler crashed\n{traceback.format_exc()}")
        finally:
            self.close()

    def close(self) -> None:
        if self.closed:
            return
        self.closed = True
        self.server.drop_connection(self)
        try:
            self.pipe.close()
        except Exception:
            pass

    # -- JSON-RPC envelope --
    def handle_payload(self, payload: bytes) -> None:
        try:
            text = payload.decode("utf-8")
        except UnicodeDecodeError as exc:
            self.send_error(None, JSONRPC_PARSE_ERROR, f"Parse error: invalid UTF-8 ({exc.reason})")
            return
        if text == "":
            self.send_error(None, JSONRPC_PARSE_ERROR, "Parse error: empty frame")
            return
        try:
            msg = json.loads(text)
        except json.JSONDecodeError as exc:
            self.send_error(None, JSONRPC_PARSE_ERROR, f"Parse error: {exc.msg} at position {exc.pos}")
            return
        if isinstance(msg, list):
            self.send_error(None, JSONRPC_INVALID_REQUEST, "Invalid Request: batch is not accepted")
            return
        if not isinstance(msg, dict):
            self.send_error(None, JSONRPC_INVALID_REQUEST, f"Invalid Request: expected object, got {type(msg).__name__}")
            return

        has_id = "id" in msg
        req_id = msg.get("id")
        id_valid = req_id is None or isinstance(req_id, str) or (
            isinstance(req_id, (int, float)) and not isinstance(req_id, bool)
        )
        if has_id and not id_valid:
            self.send_error(None, JSONRPC_INVALID_REQUEST, "Invalid Request: id must be a string, number or null")
            return
        echo_id = req_id if has_id else None

        if msg.get("jsonrpc") != "2.0":
            self.send_error(echo_id, JSONRPC_INVALID_REQUEST, "Invalid Request: jsonrpc must be \"2.0\"")
            return
        method_name = msg.get("method")
        if not isinstance(method_name, str) or method_name == "":
            self.send_error(echo_id, JSONRPC_INVALID_REQUEST, "Invalid Request: method must be a non-empty string")
            return
        params = msg.get("params", {})
        if "params" in msg and not isinstance(params, (dict, list)):
            self.send_error(echo_id, JSONRPC_INVALID_PARAMS, "Invalid params: params must be an object")
            return

        response = self.dispatch(method_name, params, echo_id)
        if has_id and response is not None:
            self.send(response)
        self.run_deferred()

    # -- dispatch --
    def dispatch(self, method_name: str, params, req_id) -> dict | None:
        spec = self.server.spec
        if method_name not in spec.methods:
            return error_response(req_id, JSONRPC_METHOD_NOT_FOUND, f"Method not found: {method_name}")
        method = spec.methods[method_name]

        if method_name != "initialize" and not self.initialized:
            return error_response(req_id, MACHINE_NOT_INITIALIZED, "Initialize this connection first")
        if not isinstance(params, dict):
            return error_response(req_id, JSONRPC_INVALID_PARAMS, "Invalid params: by-name params must be an object")

        param_errors = spec.validate_params(method, params)
        if param_errors:
            return error_response(req_id, JSONRPC_INVALID_PARAMS, "Invalid params", {"errors": param_errors})

        try:
            if method_name == "initialize":
                return ok_response(req_id, self._initialize(params))

            required = spec.method_capabilities(method)
            missing = [c for c in required if c not in self.server.capability_set]
            if missing:
                raise RpcError(MACHINE_UNSUPPORTED, f"Unsupported capability: {', '.join(missing)}", {"missing": missing})

            for condition in spec.capability_conditions(method):
                if params.get(condition["param"]) == condition["equals"]:
                    need = [str(c) for c in condition["requires"]]
                    lacking = [c for c in need if c not in self.server.capability_set]
                    if lacking:
                        raise RpcError(
                            MACHINE_UNSUPPORTED,
                            f"{condition['param']}={condition['equals']!r} requires capability {', '.join(lacking)}",
                            {"missing": lacking},
                        )

            handler = self.server.handlers.get(method_name)
            if handler is None:
                raise RpcError(MACHINE_UNSUPPORTED, f"Method {method_name} is not implemented by this server")
            if method.raw.get("x-chrix-instance-bound") and params.get("expectedId") is not None:
                target = params.get("name")
                if isinstance(target, str):
                    with self.server.lock:
                        machine = self.server.machines.get(target)
                        if machine is not None and machine["instanceId"] != params["expectedId"]:
                            raise RpcError(
                                MACHINE_CONFLICT,
                                f"expectedId does not match the current instance of {target}",
                            )
            result = handler(self.server, self, params)
        except RpcError as exc:
            return error_response(req_id, exc.code, exc.message, exc.data)
        except Exception as exc:  # noqa: BLE001
            self.server.log(f"conn#{self.cid}: {method_name} crashed\n{traceback.format_exc()}")
            return error_response(req_id, JSONRPC_INTERNAL_ERROR, f"Internal error: {exc}")

        result_errors = spec.validate_result(method, result)
        if result_errors:
            # Loud, but still return the result: the contract test validates the
            # same schema and reports the exact path instead of hiding it.
            self.server.log(f"RESULT SCHEMA VIOLATION {method_name}: {result_errors}")
        return ok_response(req_id, result)

    # -- initialize --
    def _initialize(self, params: dict) -> dict:
        major = params["major"]
        if major != self.server.spec.protocol_major:
            raise RpcError(
                MACHINE_UNSUPPORTED_VERSION,
                f"Unsupported protocol major {major}",
                {"supported": [self.server.spec.protocol_major]},
            )
        if not self.initialized:
            self.initialized = True
            self.capabilities = list(self.server.capabilities)
        return {"major": self.server.spec.protocol_major, "capabilities": list(self.capabilities or [])}


def ok_response(req_id, result) -> dict:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def error_response(req_id, code: int, message: str | None = None, data=None) -> dict:
    err: dict = {"code": code, "message": message or STANDARD_ERRORS.get(code, "error")}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": req_id, "error": err}


class Server:
    def __init__(self, spec, pipe_name: str, capabilities: list[str], stream_ttl_ms: int, log_path: str | None):
        self.spec = spec
        self.pipe_name = pipe_name
        self.capabilities = list(capabilities)
        self.capability_set = set(capabilities)
        self.stream_ttl_ms = stream_ttl_ms
        self.log_path = log_path
        self.lock = threading.RLock()
        self.stopping = threading.Event()
        self.machines: dict[str, dict] = {}
        self.files: dict[str, dict[str, bytes]] = {}
        self.dirs: dict[str, set[str]] = {}
        self.ptys: dict[tuple[str, str], dict] = {}
        self.snapshots: dict[tuple[str, str], dict] = {}
        self.shares: dict[str, list[dict]] = {}
        self.ports: dict[str, list[dict]] = {}
        self.port_owners: dict[tuple[str, int, str], tuple[str, str]] = {}
        self.permissions: dict[str, list[dict]] = {}
        self.wayland: dict[str, dict] = {}
        self.capture: dict[str, dict] = {}
        self.budgets: dict[tuple[str, str | None], dict] = {}
        self.recordings: dict[tuple[str, str], dict] = {}
        self.executions: dict[tuple[str, str], Execution] = {}
        self.completed_exits: dict[tuple[str, str], int] = {}
        self.completed_order: list[tuple[str, str]] = []
        self.projections: dict[str, dict] = {}
        self.sessions: dict[tuple[str, str], dict] = {}
        self.shm: dict[tuple[str, str], dict] = {}
        self.journal: list[dict] = []
        self.journal_mono: list[float] = []
        self.journal_bytes: list[int] = []
        self.floor = 0
        self.epoch = opaque_id()
        self.seq = 0
        self.subscriptions: dict[str, Subscription] = {}
        self.streams: dict[str, Stream] = {}
        self.connections: dict[int, Connection] = {}
        self._conn_seq = itertools.count(1)
        self._stream_seq = itertools.count(1)
        self._port_seq = 41000
        self._log_lock = threading.Lock()
        self.handlers = {
            "machine.create": Server._machine_create,
            "machine.list": Server._machine_list,
            "machine.get": Server._machine_get,
            "machine.configure": Server._machine_configure,
            "machine.start": Server._machine_start,
            "machine.stop": Server._machine_stop,
            "machine.delete": Server._machine_delete,
            "stream.open": Server._stream_open,
            "stream.close": Server._stream_close,
            "exec.run": Server._exec_run,
            "exec.cancel": Server._exec_cancel,
            "exec.spawn": Server._exec_spawn,
            "exec.wait": Server._exec_wait,
            "exec.signal": Server._exec_signal,
            "pty.open": Server._pty_open,
            "pty.resize": Server._pty_resize,
            "pty.close": Server._pty_close,
            "fs.stat": Server._fs_stat,
            "fs.list": Server._fs_list,
            "fs.read": Server._fs_read,
            "fs.write": Server._fs_write,
            "snapshot.checkpoint": Server._snapshot_checkpoint,
            "snapshot.list": Server._snapshot_list,
            "snapshot.fork": Server._snapshot_fork,
            "snapshot.restore": Server._snapshot_restore,
            "snapshot.drop": Server._snapshot_drop,
            "snapshot.tree": Server._snapshot_tree,
            "share.add": Server._share_add,
            "share.list": Server._share_list,
            "share.remove": Server._share_remove,
            "port.publish": Server._port_publish,
            "port.list": Server._port_list,
            "port.unpublish": Server._port_unpublish,
            "permissions.get": Server._permissions_get,
            "permissions.configure": Server._permissions_configure,
            "image.list": Server._image_list,
            "image.get": Server._image_get,
            "docker.endpoints": Server._docker_endpoints,
            "docker.containers": Server._docker_containers,
            "wayland.status": Server._wayland_status,
            "wayland.configure": Server._wayland_configure,
            "events.subscribe": Server._events_subscribe,
            "events.unsubscribe": Server._events_unsubscribe,
            "events.query": Server._events_query,
            "events.configure": Server._events_configure,
            "metrics.get": Server._metrics_get,
            "budget.set": Server._budget_set,
            "budget.get": Server._budget_get,
            "budget.clear": Server._budget_clear,
            "budget.resume": Server._budget_resume,
            "replay.record": Server._replay_record,
            "replay.stop": Server._replay_stop,
            "replay.start": Server._replay_start,
            "replay.list": Server._replay_list,
            "replay.drop": Server._replay_drop,
            "fs.mount": Server._fs_mount,
            "fs.umount": Server._fs_umount,
            "session.open": Server._session_open,
            "session.status": Server._session_status,
            "session.close": Server._session_close,
            "session.run": Server._session_run,
            "session.exec": Server._session_exec,
            "shm.create": Server._shm_create,
            "shm.list": Server._shm_list,
            "shm.stat": Server._shm_stat,
            "shm.read": Server._shm_read,
            "shm.write": Server._shm_write,
            "shm.close": Server._shm_close,
            "hostCommands.list": Server._hostcommands_list,
            "hostCommands.poll": Server._hostcommands_poll,
            "hostCommands.reply": Server._hostcommands_reply,
            "guest.fetch": Server._guest_fetch,
            "cli.invoke": Server._cli_invoke,
            "mcp.open": Server._mcp_open,
            "docker.template.markReady": Server._docker_mark_ready,
        }
        self.pipe_server = pipewin.PipeServer(pipe_name)

    # -- logging --
    def log(self, message: str) -> None:
        line = f"[fake {time.strftime('%H:%M:%S')}] {message}"
        with self._log_lock:
            if self.log_path:
                try:
                    with open(self.log_path, "a", encoding="utf-8") as fh:
                        fh.write(line + "\n")
                except OSError:
                    pass
            else:
                try:
                    print(line, file=sys.stderr, flush=True)
                except OSError:
                    pass

    # -- connections --
    def accept_loop(self) -> None:
        while not self.stopping.is_set():
            try:
                handle = self.pipe_server.accept(0.2)
            except pipewin.PipeError as exc:
                self.log(f"accept failed: {exc}")
                time.sleep(0.05)
                continue
            if handle is None:
                continue
            cid = next(self._conn_seq)
            conn = Connection(self, handle, cid)
            with self.lock:
                self.connections[cid] = conn
            threading.Thread(target=conn.run, name=f"conn-{cid}", daemon=True).start()

    def drop_connection(self, conn: Connection) -> None:
        with self.lock:
            self.connections.pop(conn.cid, None)
            owned = list(conn.streams)
            conn.streams.clear()
            for sub_id in list(conn.subscriptions):
                self.subscriptions.pop(sub_id, None)
            conn.subscriptions.clear()
            for key in [k for k, s in self.sessions.items() if s["conn"] is conn]:
                self.sessions.pop(key, None)
        for stream_id in owned:
            self.expire_stream(self.streams.get(stream_id), reason="connection closed")

    # -- streams --
    def expire_stream(self, stream: Stream | None, reason: str = "expired") -> None:
        if stream is None:
            return
        with self.lock:
            current = self.streams.get(stream.stream_id)
            if current is not stream:
                return
            self.streams.pop(stream.stream_id, None)
            stream.owner.streams.discard(stream.stream_id)
        self.log(f"stream {stream.stream_id} closed ({reason})")
        stream.shutdown()

    def reap_streams(self) -> None:
        now = time.monotonic()
        with self.lock:
            expired = [s for s in self.streams.values() if s.expires_at <= now]
        for stream in expired:
            self.expire_stream(stream, reason="ttl")

    def reaper_loop(self) -> None:
        while not self.stopping.wait(0.1):
            self.reap_streams()

    def _lookup_stream_locked(self, conn: Connection, stream_id: str, direction: str) -> Stream:
        stream = self.streams.get(stream_id)
        if stream is None or stream.owner is not conn:
            raise RpcError(MACHINE_NOT_FOUND, f"stream not found: {stream_id}")
        if stream.expires_at <= time.monotonic():
            raise RpcError(MACHINE_NOT_FOUND, f"stream expired: {stream_id}")
        if stream.direction != direction:
            raise RpcError(
                JSONRPC_INVALID_PARAMS,
                f"stream {stream_id} is {stream.direction}, expected {direction}",
            )
        if stream.handle is None or not stream.connected.is_set():
            raise RpcError(MACHINE_CONFLICT, f"stream {stream_id} is not connected; connect before the operation")
        return stream

    def _await_streams(self, conn: Connection, refs: list[tuple[str, str | None, str]]) -> None:
        """Give the stream accept threads a moment to observe client connects.

        Called WITHOUT the server lock: a client may connect and immediately
        send the operation, racing its stream's accept thread.
        """
        for _label, stream_id, _direction in refs:
            if stream_id is None:
                continue
            with self.lock:
                stream = self.streams.get(stream_id)
            if stream is None or stream.owner is not conn:
                continue
            if not stream.connected.is_set():
                stream.connected.wait(0.5)

    def _stream_refs(self, method_name: str, params: dict) -> list[tuple[str, str | None, str]]:
        """Stream-typed params of a method and their direction, read from x-chrix-stream-params."""
        method = self.spec.methods.get(method_name)
        if method is None:
            return []
        return [(field, params.get(field), direction) for field, direction in self.spec.stream_params(method).items()]

    def _claim_streams_locked(self, conn: Connection, refs: list[tuple[str, str | None, str]]) -> dict[str, tuple[Stream, pipewin.PipeHandle | None]]:
        """Validate every stream ref, then atomically move them to the operation.

        refs: list of (label, streamId-or-None, direction); returns label -> (stream, handle).
        """
        ids = [sid for _label, sid, _direction in refs if sid is not None]
        if len(set(ids)) != len(ids):
            raise RpcError(MACHINE_CONFLICT, "the same streamId cannot be referenced twice in one operation")
        planned: list[tuple[str, Stream]] = []
        for label, stream_id, direction in refs:
            if stream_id is None:
                continue
            planned.append((label, self._lookup_stream_locked(conn, stream_id, direction)))
        claimed: dict[str, tuple[Stream, pipewin.PipeHandle | None]] = {}
        for label, stream in planned:
            self.streams.pop(stream.stream_id, None)
            conn.streams.discard(stream.stream_id)
            handle = stream.handle
            stream.handle = None
            stream.attached = True
            claimed[label] = (stream, handle)
        return claimed

    @staticmethod
    def _release_claimed(claimed: dict[str, tuple[Stream, pipewin.PipeHandle | None]]) -> None:
        for stream, handle in claimed.values():
            if handle is not None:
                try:
                    handle.close()
                except Exception:
                    pass
            stream.shutdown()

    # -- machine helpers --
    def _machine_locked(self, name: str) -> dict:
        machine = self.machines.get(name)
        if machine is None:
            raise RpcError(MACHINE_NOT_FOUND, f"machine not found: {name}")
        return machine

    def _machine_running_locked(self, name: str) -> dict:
        machine = self._machine_locked(name)
        if machine["state"] != "running":
            raise RpcError(MACHINE_CONFLICT, f"machine {name} is {machine['state']}; operation requires running")
        return machine

    def _public(self, machine: dict) -> dict:
        public = {k: machine[k] for k in ("name", "instanceId", "arch", "cpus", "ramMiB", "image", "live", "state")}
        if "machineRevision" in self.capabilities:
            public["revision"] = machine["revision"]
        return public

    @staticmethod
    def _new_instance_id() -> str:
        value = opaque_id()
        while value == "0" * 32:
            value = opaque_id()
        return value

    def _new_machine_record(self, name: str, arch: str, cpus: int, ram: int, image: str, live: bool, state: str) -> dict:
        machine = {
            "name": name,
            "instanceId": self._new_instance_id(),
            "revision": secrets.token_hex(32),
            "arch": arch,
            "cpus": cpus,
            "ramMiB": ram,
            "image": image,
            "live": live,
            "state": state,
            "_run_id": opaque_id(),
            "_cpu_ns": 0,
            "_tasks": {},
            "_parent": None,
            "_fork_tag": None,
            "_fork_kind": None,
        }
        self.files.setdefault(name, {})
        self.dirs.setdefault(name, {"/", "/tmp", "/etc"})
        self.shares.setdefault(name, [])
        self.ports.setdefault(name, [])
        self.permissions.setdefault(name, [])
        self.wayland.setdefault(
            name, {"enabled": False, "clipboardText": False, "state": "disabled", "features": []}
        )
        return machine

    # -- pagination --
    @staticmethod
    def _paginate(items: list, limit, cursor) -> tuple[list, str | None]:
        start = 0
        if cursor is not None:
            try:
                start = int(cursor)
            except (TypeError, ValueError):
                raise RpcError(JSONRPC_INVALID_PARAMS, f"invalid cursor: {cursor!r}") from None
            if start < 0:
                raise RpcError(JSONRPC_INVALID_PARAMS, f"invalid cursor: {cursor!r}")
        limit = DEFAULT_PAGE_LIMIT if limit is None else limit
        page = items[start : start + limit]
        next_cursor = str(start + limit) if start + limit < len(items) else None
        return page, next_cursor

    # -- events --
    def _retention_for_locked(self, name: str) -> int:
        policy = self.capture.get(name)
        return int(policy["retentionSeconds"]) if policy else DEFAULT_RETENTION_SECONDS

    def _trim_journal_locked(self) -> None:
        """Keep a contiguous suffix of the journal; floor is the highest evicted seq."""
        now = time.monotonic()
        cut = 0
        for i, item in enumerate(self.journal):
            if now - self.journal_mono[i] > self._retention_for_locked(item["name"]):
                cut = i + 1  # evict the expired entry and everything before it
        while len(self.journal) - cut > JOURNAL_LIMIT:
            cut += 1
        total = sum(self.journal_bytes[cut:])
        while cut < len(self.journal) and total > JOURNAL_BYTES_LIMIT:
            total -= self.journal_bytes[cut]
            cut += 1
        if cut:
            self.floor = max(self.floor, int(self.journal[cut - 1]["cursor"]["seq"]))
            del self.journal[:cut]
            del self.journal_mono[:cut]
            del self.journal_bytes[:cut]

    def _gap_item_locked(self, reason: str) -> dict:
        return {
            "cursor": {"epoch": self.epoch, "seq": str(self.floor)},
            "timeUnixMs": int(time.time() * 1000),
            "kind": "stream.gap",
            "data": {"reason": reason},
        }

    def _validate_event_item(self, sub_id: str, item: dict) -> None:
        note = self.spec.notification("events.item")
        if note is None or note.get("params_schema") is None:
            return
        errors = self.spec.validate_instance(
            {"subscriptionId": sub_id, "item": item}, note["params_schema"], "events.item.params"
        )
        if errors:
            self.log(f"EVENT SCHEMA VIOLATION {item.get('kind')}: {errors[:4]}")

    def emit(self, kind: str, name: str, data: dict, run_id: str | None = None) -> None:
        with self.lock:
            self.seq += 1
            item = {
                "cursor": {"epoch": self.epoch, "seq": str(self.seq)},
                "timeUnixMs": int(time.time() * 1000),
                "kind": kind,
                "name": name,
                "data": data,
            }
            if run_id is not None:
                item["runId"] = run_id
            self.journal.append(item)
            self.journal_mono.append(time.monotonic())
            self.journal_bytes.append(
                len(json.dumps(item, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
            )
            self._trim_journal_locked()
            deliveries: list[Subscription] = []
            seq = self.seq
            for sub in self.subscriptions.values():
                if seq > sub.last_seq and sub.matches(item):
                    if sub.ready:
                        sub.last_seq = seq
                        deliveries.append(sub)
                    else:
                        sub.pending.append(item)
        for sub in deliveries:
            self._validate_event_item(sub.sub_id, item)
            try:
                sub.conn.send_notification("events.item", {"subscriptionId": sub.sub_id, "item": item})
            except Exception:  # noqa: BLE001
                pass

    def _resolve_after_locked(self, after, default_start: int) -> tuple[int, str | None]:
        """Boundary rules shared by events.subscribe and events.query."""
        if after is None:
            return default_start, None
        if after["epoch"] != self.epoch:
            return self.floor, "epochChanged"
        aseq = int(after["seq"])
        if aseq > self.seq:
            raise RpcError(JSONRPC_INVALID_PARAMS, f"after.seq {aseq} is ahead of head {self.seq}")
        if aseq < self.floor:
            return self.floor, "retention"
        return aseq, None

    def _head_cursor(self) -> dict:
        with self.lock:
            return {"epoch": self.epoch, "seq": str(self.seq)}

    # ================= machine.* =================
    def _machine_create(self, conn: Connection, params: dict) -> dict:
        name = params["name"]
        arch = params.get("arch", DEFAULT_ARCH)
        cpus = params.get("cpus", DEFAULT_CPUS)
        ram = params.get("ramMiB", DEFAULT_RAM_MIB)
        image = params.get("image", DEFAULT_IMAGE)
        live = params.get("live", False)
        with self.lock:
            if name in self.machines:
                raise RpcError(MACHINE_CONFLICT, f"machine already exists: {name}")
            machine = self._new_machine_record(name, arch, cpus, ram, image, live, "stopped")
            self.machines[name] = machine
            public = self._public(machine)
        self.emit("machine.created", name, {})
        return public

    def _machine_list(self, conn: Connection, params: dict) -> dict:
        with self.lock:
            return {"machines": [self._public(m) for m in self.machines.values()]}

    def _machine_get(self, conn: Connection, params: dict) -> dict:
        with self.lock:
            return self._public(self._machine_locked(params["name"]))

    def _machine_configure(self, conn: Connection, params: dict) -> dict:
        with self.lock:
            machine = self._machine_locked(params["name"])
            if machine["state"] != "stopped":
                raise RpcError(MACHINE_CONFLICT, f"machine {machine['name']} is {machine['state']}; configure requires stopped")
            if "expectedRevision" in params:
                if "machineRevision" not in self.capabilities:
                    raise RpcError(-32003, "machineRevision unavailable")
                if machine["revision"] != params["expectedRevision"]:
                    raise RpcError(MACHINE_CONFLICT, "stale configuration")
            if any(k in params and params[k] != machine[k] for k in ("cpus", "ramMiB", "live")):
                machine["revision"] = secrets.token_hex(32)
            if "cpus" in params:
                machine["cpus"] = params["cpus"]
            if "ramMiB" in params:
                machine["ramMiB"] = params["ramMiB"]
            if "live" in params:
                machine["live"] = params["live"]
            public = self._public(machine)
        self.emit("machine.configured", machine["name"], {})
        return public

    def _machine_start(self, conn: Connection, params: dict) -> dict:
        with self.lock:
            machine = self._machine_locked(params["name"])
            if machine["state"] == "paused":
                raise RpcError(MACHINE_CONFLICT, "resume the paused machine through budget.resume")
            started = machine["state"] != "running"
            if started:
                machine["state"] = "running"
                machine["_run_id"] = opaque_id()
                machine["_cpu_ns"] = 0
                machine["_tasks"].clear()
            public = self._public(machine)
            run_id = machine["_run_id"]
        if started:
            self.emit("machine.started", machine["name"], {}, run_id=run_id)
        return public

    def _machine_stop(self, conn: Connection, params: dict) -> dict:
        with self.lock:
            machine = self._machine_locked(params["name"])
            if machine["state"] == "paused":
                raise RpcError(MACHINE_CONFLICT, "cannot stop a paused machine")
            stopped = machine["state"] == "running"
            if stopped:
                machine["state"] = "stopped"
            public = self._public(machine)
            run_id = machine["_run_id"]
        if stopped:
            self.emit("machine.stopped", machine["name"], {}, run_id=run_id)
        return public

    def _machine_delete(self, conn: Connection, params: dict) -> dict:
        with self.lock:
            machine = self._machine_locked(params["name"])
            if machine["state"] != "stopped":
                raise RpcError(MACHINE_CONFLICT, f"machine {machine['name']} is {machine['state']}; delete requires stopped")
            name = machine["name"]
            self.machines.pop(name, None)
            self.files.pop(name, None)
            self.dirs.pop(name, None)
            self.shares.pop(name, None)
            for key in [k for k in self.snapshots if k[0] == name]:
                self.snapshots.pop(key, None)
            for port in self.ports.pop(name, []):
                self.port_owners.pop((port["hostIp"], port["hostPort"], port["protocol"]), None)
            self.permissions.pop(name, None)
            self.wayland.pop(name, None)
            self.capture.pop(name, None)
            for key in [k for k in self.budgets if k[0] == name]:
                self.budgets.pop(key, None)
            for key in [k for k in self.recordings if k[0] == name]:
                self.recordings.pop(key, None)
            for key in [k for k in self.ptys if k[0] == name]:
                self.ptys.pop(key, None)
            self.projections.pop(name, None)
            for key in [k for k in self.sessions if k[0] == name]:
                self.sessions.pop(key, None)
            for key in [k for k in self.shm if k[0] == name]:
                self.shm.pop(key, None)
        self.emit("machine.deleted", name, {})
        return {"deleted": True}

    # ================= stream.* =================
    def _stream_open(self, conn: Connection, params: dict) -> dict:
        direction = params["direction"]
        with self.lock:
            if len(conn.streams) >= MAX_OPEN_STREAMS_PER_CONNECTION:
                raise RpcError(MACHINE_CONFLICT, "too many open streams on this connection")
            stream_id = f"st-{next(self._stream_seq)}-{secrets.token_hex(4)}"
            pipe_name = f"chrix-stream-{secrets.token_hex(8)}"
            stream = Stream(self, stream_id, direction, pipe_name, conn, self.stream_ttl_ms)
            self.streams[stream_id] = stream
            conn.streams.add(stream_id)
            return {"streamId": stream_id, "pipeName": pipe_name}

    def _stream_close(self, conn: Connection, params: dict) -> dict:
        stream_id = params["streamId"]
        with self.lock:
            stream = self.streams.get(stream_id)
            if stream is None or stream.owner is not conn:
                raise RpcError(MACHINE_NOT_FOUND, f"stream not found: {stream_id}")
        # The client may have connected to the pipe just before this call; give
        # the accept thread a brief moment to observe it so "attached" is accurate.
        if not stream.attached:
            stream.connected.wait(0.05)
        with self.lock:
            stream = self.streams.get(stream_id)
            if stream is None or stream.owner is not conn:
                raise RpcError(MACHINE_NOT_FOUND, f"stream not found: {stream_id}")
            if stream.attached:
                raise RpcError(MACHINE_CONFLICT, f"stream {stream_id} is attached to an operation or connected")
            self.streams.pop(stream_id, None)
            conn.streams.discard(stream_id)
        stream.shutdown()
        return {"closed": True}

    # ================= exec.* =================
    def _start_execution_locked(self, name: str, exec_id: str | None, task_id: str | None) -> Execution:
        if exec_id is None:
            exec_id = f"x-{secrets.token_hex(8)}"
        key = (name, exec_id)
        if key in self.executions:
            raise RpcError(MACHINE_CONFLICT, f"executionId {exec_id} is already active on {name}")
        execution = Execution(name, exec_id, task_id)
        machine = self._machine_locked(name)
        # A deterministic work unit per accepted command, scoped to this run.
        machine["_cpu_ns"] += 1_000_000
        if task_id is not None:
            machine["_tasks"][task_id] = opaque_id()
        self.executions[key] = execution
        return execution

    def _finish_execution(self, execution: Execution, exit_code: int) -> None:
        key = (execution.machine, execution.execution_id)
        with self.lock:
            execution.exit_code = exit_code
            if self.executions.get(key) is execution:
                self.executions.pop(key, None)
            self.completed_exits[key] = exit_code
            self.completed_order.append(key)
            if len(self.completed_order) > COMPLETED_EXECUTION_HISTORY:
                old = self.completed_order[: len(self.completed_order) - COMPLETED_EXECUTION_HISTORY]
                del self.completed_order[: len(self.completed_order) - COMPLETED_EXECUTION_HISTORY]
                for stale in old:
                    self.completed_exits.pop(stale, None)
            run_id = self.machines.get(execution.machine, {}).get("_run_id")
        data = {"executionId": execution.execution_id, "exit": exit_code}
        if execution.task_id is not None:
            data["taskId"] = execution.task_id
        self.emit("exec.exited", execution.machine, data, run_id=run_id)
        execution.done.set()

    def _exec_run(self, conn: Connection, params: dict) -> dict:
        name = params["name"]
        argv = list(params["argv"])
        if argv[0] == "":
            raise RpcError(JSONRPC_INVALID_PARAMS, "argv[0] must be nonempty")
        refs = self._stream_refs("exec.run", params)
        self._await_streams(conn, refs)
        with self.lock:
            machine = self._machine_running_locked(name)
            run_id = machine["_run_id"]
            claimed = self._claim_streams_locked(conn, refs)
            execution = self._start_execution_locked(name, params.get("executionId"), params.get("taskId"))
        started = {"executionId": execution.execution_id}
        if execution.task_id is not None:
            started["taskId"] = execution.task_id
        self.emit("exec.started", name, started, run_id=run_id)
        exit_code = 1
        try:
            exit_code = self._run_execution(
                argv, params.get("cwd"), params.get("timeoutMs"), claimed, execution
            )
            return {"exit": exit_code}
        finally:
            self._release_claimed(claimed)
            self._finish_execution(execution, exit_code)

    def _exec_spawn(self, conn: Connection, params: dict) -> dict:
        name = params["name"]
        argv = list(params["argv"])
        if argv[0] == "":
            raise RpcError(JSONRPC_INVALID_PARAMS, "argv[0] must be nonempty")
        refs = self._stream_refs("exec.spawn", params)
        self._await_streams(conn, refs)
        with self.lock:
            machine = self._machine_running_locked(name)
            run_id = machine["_run_id"]
            claimed = self._claim_streams_locked(conn, refs)
            execution = self._start_execution_locked(name, params.get("executionId"), params.get("taskId"))
        started = {"executionId": execution.execution_id}
        if execution.task_id is not None:
            started["taskId"] = execution.task_id
        self.emit("exec.started", name, started, run_id=run_id)

        def worker():
            exit_code = 1
            try:
                exit_code = self._run_execution(argv, params.get("cwd"), params.get("timeoutMs"), claimed, execution)
            finally:
                self._release_claimed(claimed)
                self._finish_execution(execution, exit_code)

        threading.Thread(target=worker, name=f"spawn-{execution.execution_id}", daemon=True).start()
        return {"executionId": execution.execution_id}

    def _exec_wait(self, conn: Connection, params: dict) -> dict:
        name = params["name"]
        exec_id = params["executionId"]
        timeout_ms = params.get("timeoutMs")
        with self.lock:
            self._machine_locked(name)
            execution = self.executions.get((name, exec_id))
        if execution is not None:
            if timeout_ms is None:
                execution.done.wait()
            else:
                if not execution.done.wait(timeout_ms / 1000.0):
                    raise RpcError(MACHINE_CONFLICT, f"wait timed out after {timeout_ms} ms")
            return {"exit": execution.exit_code}
        with self.lock:
            if (name, exec_id) in self.completed_exits:
                return {"exit": self.completed_exits[(name, exec_id)]}
        raise RpcError(MACHINE_NOT_FOUND, f"execution not found: {exec_id}")

    def _exec_cancel(self, conn: Connection, params: dict) -> dict:
        name = params["name"]
        exec_id = params["executionId"]
        with self.lock:
            self._machine_locked(name)
            execution = self.executions.get((name, exec_id))
            if execution is not None:
                if execution.done.is_set():
                    return {"cancelled": False}
                execution.cancel.set()
                return {"cancelled": True}
            if (name, exec_id) in self.completed_exits:
                return {"cancelled": False}
        raise RpcError(MACHINE_NOT_FOUND, f"execution not found: {exec_id}")

    def _exec_signal(self, conn: Connection, params: dict) -> dict:
        name = params["name"]
        exec_id = params["executionId"]
        signum = params["signal"]
        with self.lock:
            self._machine_locked(name)
            execution = self.executions.get((name, exec_id))
            if execution is None:
                if (name, exec_id) in self.completed_exits:
                    raise RpcError(MACHINE_CONFLICT, f"execution {exec_id} already completed")
                raise RpcError(MACHINE_NOT_FOUND, f"execution not found: {exec_id}")
            if execution.done.is_set():
                raise RpcError(MACHINE_CONFLICT, f"execution {exec_id} already completed")
            if signum != 0:
                execution.signal_value = signum
                execution.cancel.set()
        return {"sent": True}

    # -- simulated guest execution --
    def _read_all(self, handle: pipewin.PipeHandle, limit: int = 64 << 20) -> bytes:
        out = bytearray()
        while True:
            chunk = handle.read_some(65536, timeout=30.0)
            if not chunk:
                return bytes(out)
            out += chunk
            if len(out) > limit:
                raise RpcError(JSONRPC_INTERNAL_ERROR, "stdin exceeds fake server limit")

    def _run_execution(self, argv, cwd, timeout_ms, claimed, execution: Execution, command: str | None = None) -> int:
        stdin_handle = claimed["stdin"][1] if "stdin" in claimed else None
        stdout_handle = claimed["stdout"][1] if "stdout" in claimed else None
        stderr_handle = claimed["stderr"][1] if "stderr" in claimed else None

        stdin_data = b""
        if stdin_handle is not None:
            try:
                stdin_data = self._read_all(stdin_handle)
            finally:
                try:
                    stdin_handle.close()
                except Exception:
                    pass
                stdin_handle = None

        state = {"stdin": stdin_data, "cwd": cwd or "/"}

        def sleep_for(seconds: float) -> tuple[int, bytes, bytes]:
            deadline = time.monotonic() + seconds
            limit = None if timeout_ms is None else time.monotonic() + timeout_ms / 1000.0
            while True:
                if execution.cancel.is_set():
                    sig = execution.signal_value
                    return (128 + sig if sig else 143), b"", b""
                now = time.monotonic()
                if limit is not None and now >= limit:
                    return 124, b"", b""
                if now >= deadline:
                    return 0, b"", b""
                wait = min(deadline, limit) - now if limit is not None else deadline - now
                if execution.cancel.wait(min(max(wait, 0.0), 0.02)):
                    sig = execution.signal_value
                    return (128 + sig if sig else 143), b"", b""

        if command is None:
            exit_code, out, err = self._simulate(argv, state, sleep_for)
        else:
            exit_code, out, err = self._simulate_script(command, state, sleep_for)
        for handle, data in ((stdout_handle, out), (stderr_handle, err)):
            if handle is None:
                continue
            try:
                if data:
                    handle.write_all(data, timeout=30.0)
            finally:
                try:
                    handle.close()
                except Exception:
                    pass
        return exit_code

    def _simulate(self, argv: list[str], state: dict, sleep_for) -> tuple[int, bytes, bytes]:
        program = argv[0].rsplit("/", 1)[-1]
        args = argv[1:]
        if program == "echo":
            return 0, (" ".join(args) + "\n").encode("utf-8"), b""
        if program == "true":
            return 0, b"", b""
        if program == "false":
            return 1, b"", b""
        if program == "cat":
            return 0, state["stdin"], b""
        if program == "pwd":
            return 0, (state["cwd"] + "\n").encode("utf-8"), b""
        if program == "sleep":
            try:
                seconds = float(args[0]) if args else 0.0
            except ValueError:
                return 1, b"", b"sleep: invalid time interval\n"
            code, out, err = sleep_for(seconds)
            return code, out, err
        if program == "sh":
            if len(args) >= 2 and args[0] == "-c":
                return self._simulate_script(args[1], state, sleep_for)
            if not args:
                script = state["stdin"].decode("utf-8", "replace")
                if not script.strip():
                    return 0, b"", b""
                return self._simulate_script(script, state, sleep_for)
            return 0, b"", b""
        return 127, b"", b""

    def _simulate_script(self, script: str, state: dict, sleep_for) -> tuple[int, bytes, bytes]:
        stdout = bytearray()
        stderr = bytearray()
        exit_code = 0
        for raw in script.split(";"):
            piece = raw.strip()
            if not piece:
                continue
            to_stderr = False
            if piece.endswith(">&2"):
                to_stderr = True
                piece = piece[:-3].strip()
            elif piece.endswith("2>&1"):
                piece = piece[:-4].strip()
            try:
                tokens = shlex.split(piece, posix=True)
            except ValueError as exc:
                return 2, b"", f"sh: syntax error: {exc}\n".encode("utf-8")
            if not tokens:
                continue
            cmd, rest = tokens[0], tokens[1:]
            sink = stderr if to_stderr else stdout
            if cmd == "printf":
                if not rest:
                    continue
                sink += _printf(rest[0], rest[1:]).encode("utf-8")
            elif cmd == "echo":
                sink += (" ".join(rest) + "\n").encode("utf-8")
            elif cmd == "cat":
                sink += state["stdin"]
            elif cmd == "pwd":
                sink += (state["cwd"] + "\n").encode("utf-8")
            elif cmd == "true":
                pass
            elif cmd == "false":
                exit_code = 1
            elif cmd == "exit":
                try:
                    exit_code = int(rest[0]) & 0xFF if rest else 0
                except ValueError:
                    exit_code = 2
                return exit_code, bytes(stdout), bytes(stderr)
            elif cmd == "sleep":
                try:
                    seconds = float(rest[0]) if rest else 0.0
                except ValueError:
                    return 1, bytes(stdout), bytes(stderr) + b"sleep: invalid time interval\n"
                code, _out, _err = sleep_for(seconds)
                exit_code = code
                if code != 0:
                    return code, bytes(stdout), bytes(stderr)
            else:
                return 127, bytes(stdout), bytes(stderr)
        return exit_code, bytes(stdout), bytes(stderr)

    # ================= pty.* =================
    def _pty_open(self, conn: Connection, params: dict) -> dict:
        name = params["name"]
        argv = list(params.get("argv") or ["/bin/sh"])
        if argv[0] == "":
            raise RpcError(JSONRPC_INVALID_PARAMS, "argv[0] must be nonempty")
        refs = self._stream_refs("pty.open", params)
        self._await_streams(conn, refs)
        with self.lock:
            machine = self._machine_running_locked(name)
            run_id = machine["_run_id"]
            claimed = self._claim_streams_locked(conn, refs)
            execution = self._start_execution_locked(name, None, params.get("taskId"))
            pty_id = f"pty-{secrets.token_hex(6)}"
            self.ptys[(name, pty_id)] = {
                "ptyId": pty_id,
                "execution": execution,
                "cols": params["cols"],
                "rows": params["rows"],
                "closed": False,
            }
        self.emit("exec.started", name, {"executionId": execution.execution_id}, run_id=run_id)

        def worker():
            exit_code = 1
            try:
                exit_code = self._run_execution(argv, params.get("cwd"), params.get("timeoutMs"), claimed, execution)
            finally:
                self._release_claimed(claimed)
                self._finish_execution(execution, exit_code)

        threading.Thread(target=worker, name=f"pty-{pty_id}", daemon=True).start()
        return {"ptyId": pty_id, "executionId": execution.execution_id}

    def _pty_resize(self, conn: Connection, params: dict) -> dict:
        name = params["name"]
        pty_id = params["ptyId"]
        with self.lock:
            self._machine_locked(name)
            pty = self.ptys.get((name, pty_id))
            if pty is None or pty["closed"]:
                raise RpcError(MACHINE_NOT_FOUND, f"pty not found: {pty_id}")
            pty["cols"] = params["cols"]
            pty["rows"] = params["rows"]
            return {"cols": pty["cols"], "rows": pty["rows"]}

    def _pty_close(self, conn: Connection, params: dict) -> dict:
        name = params["name"]
        pty_id = params["ptyId"]
        with self.lock:
            self._machine_locked(name)
            pty = self.ptys.get((name, pty_id))
            if pty is None or pty["closed"]:
                raise RpcError(MACHINE_NOT_FOUND, f"pty not found: {pty_id}")
            pty["closed"] = True
            execution = pty["execution"]
        if not execution.done.is_set():
            execution.signal_value = 1  # SIGHUP hangup
            execution.cancel.set()
        return {"closed": True}

    # ================= fs.* =================
    @staticmethod
    def _norm_path(path: str) -> str:
        if path == "/":
            return "/"
        if "//" in path or "\u0000" in path:
            raise RpcError(JSONRPC_INVALID_PARAMS, f"invalid guest path: {path!r}")
        parts = [p for p in path.split("/") if p != ""]
        if any(p in (".", "..") for p in parts):
            raise RpcError(JSONRPC_INVALID_PARAMS, f"invalid guest path: {path!r}")
        return "/" + "/".join(parts)

    def _fs_ready(self, name: str) -> tuple[dict[str, bytes], set[str]]:
        machine = self.machines.get(name)
        if machine is None:
            raise RpcError(MACHINE_NOT_FOUND, f"machine not found: {name}")
        if machine["state"] != "running":
            raise RpcError(MACHINE_CONFLICT, f"machine {name} is {machine['state']}; fs requires running")
        return self.files[name], self.dirs[name]

    @staticmethod
    def _file_info(path: str, kind: str, size: int | None = None) -> dict:
        info = {"path": path, "kind": kind}
        if size is not None:
            info["sizeBytes"] = size
        return info

    def _fs_stat(self, conn: Connection, params: dict) -> dict:
        path = self._norm_path(params["path"])
        with self.lock:
            files, dirs = self._fs_ready(params["name"])
            if path in dirs:
                return self._file_info(path, "directory")
            if path in files:
                return self._file_info(path, "file", len(files[path]))
        raise RpcError(MACHINE_NOT_FOUND, f"path not found: {path}")

    def _fs_list(self, conn: Connection, params: dict) -> dict:
        path = self._norm_path(params["path"])
        with self.lock:
            files, dirs = self._fs_ready(params["name"])
            if path not in dirs:
                if path in files:
                    raise RpcError(MACHINE_CONFLICT, f"not a directory: {path}")
                raise RpcError(MACHINE_NOT_FOUND, f"path not found: {path}")
            prefix = "/" if path == "/" else path + "/"
            entries = []
            for fpath, data in files.items():
                if fpath.startswith(prefix) and "/" not in fpath[len(prefix) :]:
                    entries.append(self._file_info(fpath, "file", len(data)))
            for dpath in dirs:
                if dpath != path and dpath.startswith(prefix) and "/" not in dpath[len(prefix) :]:
                    entries.append(self._file_info(dpath, "directory"))
            entries.sort(key=lambda e: e["path"])
            page, cursor = self._paginate(entries, params.get("limit"), params.get("cursor"))
            result = {"entries": page}
            if cursor is not None:
                result["cursor"] = cursor
            return result

    def _fs_write(self, conn: Connection, params: dict) -> dict:
        name = params["name"]
        path = self._norm_path(params["path"])
        overwrite = params.get("overwrite", False)
        expected_bytes = params.get("expectedBytes")
        refs = self._stream_refs("fs.write", params)
        self._await_streams(conn, refs)
        with self.lock:
            files, dirs = self._fs_ready(name)
            if path in dirs:
                raise RpcError(MACHINE_CONFLICT, f"path is a directory: {path}")
            if path in files and not overwrite:
                raise RpcError(MACHINE_CONFLICT, f"file exists: {path} (overwrite is false)")
            claimed = self._claim_streams_locked(conn, refs)
        try:
            stream, handle = claimed["streamId"]
            data = b""
            if handle is not None:
                try:
                    data = self._read_all(handle)
                finally:
                    try:
                        handle.close()
                    except Exception:
                        pass
            if expected_bytes is not None and len(data) != expected_bytes:
                raise RpcError(
                    MACHINE_CONFLICT,
                    f"expected {expected_bytes} bytes but received {len(data)}; the file was not published",
                )
            with self.lock:
                files, dirs = self.files[name], self.dirs[name]
                parent = path.rsplit("/", 1)[0] or "/"
                while parent and parent not in dirs:
                    dirs.add(parent)
                    if parent == "/":
                        break
                    parent = parent.rsplit("/", 1)[0] or "/"
                files[path] = data
            return {"bytesWritten": len(data)}
        finally:
            self._release_claimed(claimed)

    def _fs_read(self, conn: Connection, params: dict) -> dict:
        name = params["name"]
        path = self._norm_path(params["path"])
        refs = self._stream_refs("fs.read", params)
        self._await_streams(conn, refs)
        with self.lock:
            files, dirs = self._fs_ready(name)
            if path not in files:
                if path in dirs:
                    raise RpcError(MACHINE_CONFLICT, f"path is a directory: {path}")
                raise RpcError(MACHINE_NOT_FOUND, f"path not found: {path}")
            data = files[path]
            offset = params.get("offsetBytes", 0)
            length = params.get("lengthBytes")
            chunk = data[offset : offset + length] if length is not None else data[offset:]
            claimed = self._claim_streams_locked(conn, refs)
        try:
            _stream, handle = claimed["streamId"]
            if handle is not None:
                try:
                    if chunk:
                        handle.write_all(chunk, timeout=30.0)
                finally:
                    try:
                        handle.close()
                    except Exception:
                        pass
            return {"bytesRead": len(chunk)}
        finally:
            self._release_claimed(claimed)

    # ================= snapshot.* =================
    @staticmethod
    def _snapshot_public(snap: dict) -> dict:
        return {k: snap[k] for k in ("name", "tag", "arch", "kind", "createdAt")}

    def _resolve_snapshot_kind_locked(self, machine: dict, kind: str | None) -> str:
        if kind is None:
            if machine["state"] == "running" and machine["live"]:
                kind = "live"
            else:
                kind = "cold"
        if kind == "live":
            if "liveFork" not in self.capability_set:
                raise RpcError(MACHINE_UNSUPPORTED, "live checkpoint requires the liveFork capability")
            if not machine["live"]:
                raise RpcError(MACHINE_UNSUPPORTED, f"machine {machine['name']} is not a live machine; live state cannot be captured")
            if machine["state"] != "running":
                raise RpcError(MACHINE_CONFLICT, f"live checkpoint requires a running machine (state={machine['state']})")
        else:
            if machine["state"] != "stopped":
                raise RpcError(MACHINE_CONFLICT, f"cold checkpoint requires a stopped machine (state={machine['state']})")
        return kind

    def _snapshot_checkpoint(self, conn: Connection, params: dict) -> dict:
        name = params["name"]
        tag = params["tag"]
        with self.lock:
            machine = self._machine_locked(name)
            kind = self._resolve_snapshot_kind_locked(machine, params.get("kind"))
            if (name, tag) in self.snapshots:
                raise RpcError(MACHINE_CONFLICT, f"checkpoint already exists: {name}/{tag}")
            snap = {
                "name": name,
                "tag": tag,
                "arch": machine["arch"],
                "kind": kind,
                "createdAt": utc_now(),
                "_config": {k: machine[k] for k in ("arch", "cpus", "ramMiB", "image", "live")},
                "_shares": [dict(s) for s in self.shares.get(name, [])],
                "_permissions": [dict(p) for p in self.permissions.get(name, [])],
            }
            self.snapshots[(name, tag)] = snap
            public = self._snapshot_public(snap)
        self.emit("snapshot.created", name, {"tag": tag})
        return public

    def _snapshot_list(self, conn: Connection, params: dict) -> dict:
        name = params["name"]
        with self.lock:
            self._machine_locked(name)
            snaps = [self._snapshot_public(s) for key, s in self.snapshots.items() if key[0] == name]
        snaps.sort(key=lambda s: (s["createdAt"], s["tag"]))
        page, cursor = self._paginate(snaps, params.get("limit"), params.get("cursor"))
        result = {"snapshots": page}
        if cursor is not None:
            result["cursor"] = cursor
        return result

    def _create_child_locked(self, parent: dict, target: str, kind: str, tag: str | None, source: dict) -> dict:
        if target in self.machines:
            raise RpcError(MACHINE_CONFLICT, f"target machine already exists: {target}")
        state = "running" if kind == "live" else "stopped"
        child = self._new_machine_record(
            target, source["arch"], source["cpus"], source["ramMiB"], source["image"], source["live"], state
        )
        child["_parent"] = parent["name"]
        child["_fork_tag"] = tag
        child["_fork_kind"] = kind
        self.machines[target] = child
        # machine-owned data copy; host ports are not inherited
        self.files[target] = dict(self.files.get(parent["name"], {}))
        self.dirs[target] = set(self.dirs.get(parent["name"], {"/", "/tmp", "/etc"}))
        self.shares[target] = [dict(s) for s in self.shares.get(parent["name"], [])]
        self.permissions[target] = [dict(p) for p in self.permissions.get(parent["name"], [])]
        return child

    def _snapshot_fork(self, conn: Connection, params: dict) -> dict:
        name = params["name"]
        target = params["target"]
        tag = params.get("tag")
        with self.lock:
            machine = self._machine_locked(name)
            if target in self.machines:
                raise RpcError(MACHINE_CONFLICT, f"target machine already exists: {target}")
            kind = self._resolve_snapshot_kind_locked(machine, params.get("kind"))
            if tag is not None:
                if (name, tag) in self.snapshots:
                    raise RpcError(MACHINE_CONFLICT, f"checkpoint already exists: {name}/{tag}")
                self.snapshots[(name, tag)] = {
                    "name": name,
                    "tag": tag,
                    "arch": machine["arch"],
                    "kind": kind,
                    "createdAt": utc_now(),
                    "_config": {k: machine[k] for k in ("arch", "cpus", "ramMiB", "image", "live")},
                    "_shares": [dict(s) for s in self.shares.get(name, [])],
                    "_permissions": [dict(p) for p in self.permissions.get(name, [])],
                }
            source = {k: machine[k] for k in ("arch", "cpus", "ramMiB", "image", "live")}
            child = self._create_child_locked(machine, target, kind, tag, source)
            public = self._public(child)
        if tag is not None:
            self.emit("snapshot.created", name, {"tag": tag})
        data = {"target": target}
        if tag is not None:
            data["tag"] = tag
        self.emit("snapshot.forked", name, data)
        return public

    def _snapshot_restore(self, conn: Connection, params: dict) -> dict:
        name = params["name"]
        tag = params["tag"]
        target = params["target"]
        with self.lock:
            machine = self._machine_locked(name)
            snap = self.snapshots.get((name, tag))
            if snap is None:
                raise RpcError(MACHINE_NOT_FOUND, f"checkpoint not found: {name}/{tag}")
            if target in self.machines:
                raise RpcError(MACHINE_CONFLICT, f"target machine already exists: {target}")
            kind = snap["kind"]
            if kind == "live" and "liveFork" not in self.capability_set:
                raise RpcError(MACHINE_UNSUPPORTED, "live restore requires the liveFork capability")
            source = dict(snap["_config"])
            child = self._create_child_locked(machine, target, kind, tag, source)
            public = self._public(child)
        self.emit("snapshot.restored", name, {"target": target, "tag": tag})
        return public

    def _snapshot_drop(self, conn: Connection, params: dict) -> dict:
        name = params["name"]
        tag = params["tag"]
        with self.lock:
            self._machine_locked(name)
            if (name, tag) not in self.snapshots:
                raise RpcError(MACHINE_NOT_FOUND, f"checkpoint not found: {name}/{tag}")
            self.snapshots.pop((name, tag), None)
        self.emit("snapshot.dropped", name, {"tag": tag})
        return {"removed": True}

    def _snapshot_tree(self, conn: Connection, params: dict) -> dict:
        name = params.get("name")
        with self.lock:
            if name is not None:
                self._machine_locked(name)
                selected = [name]
                changed = True
                while changed:
                    changed = False
                    for mname, machine in self.machines.items():
                        if mname not in selected and machine["_parent"] in selected:
                            selected.append(mname)
                            changed = True
            else:
                selected = list(self.machines)
            nodes = []
            for mname in selected:
                machine = self.machines[mname]
                node = {"name": mname}
                if machine["_parent"] is not None:
                    node["parent"] = machine["_parent"]
                if machine["_fork_tag"] is not None:
                    node["tag"] = machine["_fork_tag"]
                if machine["_fork_kind"] is not None:
                    node["kind"] = machine["_fork_kind"]
                nodes.append(node)
        page, cursor = self._paginate(nodes, params.get("limit"), params.get("cursor"))
        result = {"nodes": page}
        if cursor is not None:
            result["cursor"] = cursor
        return result

    # ================= share.* =================
    def _share_add(self, conn: Connection, params: dict) -> dict:
        name = params["name"]
        with self.lock:
            self._machine_locked(name)
            shares = self.shares.setdefault(name, [])
            if any(s["path"] == params["path"] for s in shares):
                raise RpcError(MACHINE_CONFLICT, f"guest path already shared: {params['path']}")
            share = {
                "shareId": f"sh-{secrets.token_hex(6)}",
                "hostPath": params["hostPath"],
                "path": params["path"],
                "mode": params.get("mode", "ro"),
            }
            shares.append(share)
            return dict(share)

    def _share_list(self, conn: Connection, params: dict) -> dict:
        with self.lock:
            self._machine_locked(params["name"])
            shares = [dict(s) for s in self.shares.get(params["name"], [])]
        page, cursor = self._paginate(shares, params.get("limit"), params.get("cursor"))
        result = {"shares": page}
        if cursor is not None:
            result["cursor"] = cursor
        return result

    def _share_remove(self, conn: Connection, params: dict) -> dict:
        with self.lock:
            self._machine_locked(params["name"])
            shares = self.shares.setdefault(params["name"], [])
            for i, share in enumerate(shares):
                if share["shareId"] == params["shareId"]:
                    del shares[i]
                    return {"removed": True}
        raise RpcError(MACHINE_NOT_FOUND, f"share not found: {params['shareId']}")

    # ================= port.* =================
    def _port_publish(self, conn: Connection, params: dict) -> dict:
        name = params["name"]
        host_ip = params.get("hostIp", "127.0.0.1")
        protocol = params.get("protocol", "tcp")
        guest_port = params["guestPort"]
        host_port = params["hostPort"]
        if host_ip in ("0.0.0.0", "::", "*"):
            raise RpcError(JSONRPC_INVALID_PARAMS, "wildcard host addresses are not allowed")
        try:
            ipaddress.IPv4Address(host_ip)
        except ValueError:
            raise RpcError(JSONRPC_INVALID_PARAMS, f"invalid IPv4 host address: {host_ip!r}") from None
        with self.lock:
            self._machine_locked(name)
            if host_port == 0:
                while True:
                    self._port_seq += 1
                    if self._port_seq > 65535:
                        self._port_seq = 41000
                    if (host_ip, self._port_seq, protocol) not in self.port_owners:
                        host_port = self._port_seq
                        break
            key = (host_ip, host_port, protocol)
            if key in self.port_owners:
                raise RpcError(MACHINE_CONFLICT, f"host port already published: {host_ip}:{host_port}/{protocol}")
            port = {
                "portId": f"pt-{secrets.token_hex(6)}",
                "hostIp": host_ip,
                "hostPort": host_port,
                "guestPort": guest_port,
                "protocol": protocol,
            }
            self.ports.setdefault(name, []).append(port)
            self.port_owners[key] = (name, port["portId"])
            return dict(port)

    def _port_list(self, conn: Connection, params: dict) -> dict:
        with self.lock:
            self._machine_locked(params["name"])
            ports = [dict(p) for p in self.ports.get(params["name"], [])]
        page, cursor = self._paginate(ports, params.get("limit"), params.get("cursor"))
        result = {"ports": page}
        if cursor is not None:
            result["cursor"] = cursor
        return result

    def _port_unpublish(self, conn: Connection, params: dict) -> dict:
        with self.lock:
            self._machine_locked(params["name"])
            ports = self.ports.setdefault(params["name"], [])
            for i, port in enumerate(ports):
                if port["portId"] == params["portId"]:
                    del ports[i]
                    self.port_owners.pop((port["hostIp"], port["hostPort"], port["protocol"]), None)
                    return {"removed": True}
        raise RpcError(MACHINE_NOT_FOUND, f"port publication not found: {params['portId']}")

    # ================= permissions.* =================
    def _permissions_get(self, conn: Connection, params: dict) -> dict:
        with self.lock:
            self._machine_locked(params["name"])
            return {"grants": [dict(g) for g in self.permissions.get(params["name"], [])]}

    def _permissions_configure(self, conn: Connection, params: dict) -> dict:
        with self.lock:
            self._machine_locked(params["name"])
            self.permissions[params["name"]] = [dict(g) for g in params["grants"]]
            return {"grants": [dict(g) for g in params["grants"]]}

    # ================= image.* =================
    def _image_list(self, conn: Connection, params: dict) -> dict:
        arch = params.get("arch")
        images = [dict(img) for img in IMAGES if arch is None or img["arch"] == arch]
        page, cursor = self._paginate(images, params.get("limit"), params.get("cursor"))
        result = {"images": page}
        if cursor is not None:
            result["cursor"] = cursor
        return result

    def _image_get(self, conn: Connection, params: dict) -> dict:
        image = params["image"]
        arch = params.get("arch", DEFAULT_ARCH)
        for entry in IMAGES:
            if entry["image"] == image and entry["arch"] == arch:
                return dict(entry)
        raise RpcError(MACHINE_NOT_FOUND, f"image not found: {image} ({arch})")

    # ================= docker.* =================
    def _docker_endpoints(self, conn: Connection, params: dict) -> dict:
        endpoints = []
        if "dockerEngine" in self.capability_set:
            endpoints.append(
                {"mode": "engine", "contextName": "chrix-engine", "endpoint": "npipe:////./pipe/chrix-engine"}
            )
        if "dockerIsolated" in self.capability_set:
            endpoints.append({"mode": "isolated", "contextName": "chrix", "endpoint": "npipe:////./pipe/chrix"})
        return {"endpoints": endpoints}

    def _docker_containers(self, conn: Connection, params: dict) -> dict:
        return {"containers": []}

    # ================= wayland.* =================
    def _wayland_public(self, name: str) -> dict:
        state = self.wayland.setdefault(
            name, {"enabled": False, "clipboardText": False, "state": "disabled", "features": []}
        )
        return {"name": name, **{k: state[k] for k in ("enabled", "clipboardText", "state", "features")}}

    def _wayland_status(self, conn: Connection, params: dict) -> dict:
        with self.lock:
            self._machine_locked(params["name"])
            return self._wayland_public(params["name"])

    def _wayland_configure(self, conn: Connection, params: dict) -> dict:
        with self.lock:
            self._machine_locked(params["name"])
            state = self.wayland.setdefault(
                params["name"], {"enabled": False, "clipboardText": False, "state": "disabled", "features": []}
            )
            state["enabled"] = params["enabled"]
            if "clipboardText" in params:
                state["clipboardText"] = params["clipboardText"]
            state["state"] = "waiting" if state["enabled"] else "disabled"
            state["features"] = []
            return self._wayland_public(params["name"])

    # ================= events.* =================
    def _check_event_kinds_locked(self, kinds) -> None:
        if not kinds:
            return
        for kind in kinds:
            capability = self.spec.event_kind_capabilities.get(kind)
            if capability is not None and capability not in self.capability_set:
                raise RpcError(
                    MACHINE_UNSUPPORTED,
                    f"event kind {kind} requires capability {capability}",
                    {"missing": [capability]},
                )

    def _events_subscribe(self, conn: Connection, params: dict) -> dict:
        name = params.get("name")
        kinds = params.get("kinds")
        after = params.get("after")
        with self.lock:
            self._check_event_kinds_locked(kinds)
            if len(conn.subscriptions) >= MAX_SUBSCRIPTIONS_PER_CONNECTION:
                raise RpcError(MACHINE_CONFLICT, "too many subscriptions on this connection")
            if len(self.subscriptions) >= MAX_SUBSCRIPTIONS_PER_DAEMON:
                raise RpcError(MACHINE_CONFLICT, "too many subscriptions on this daemon")
            self._trim_journal_locked()
            head = {"epoch": self.epoch, "seq": str(self.seq)}
            # without after: subscribe at the current head (live only);
            # with after: backfill exclusively after that position, then live.
            start, gap_reason = self._resolve_after_locked(after, self.seq)
            kinds_set = set(kinds) if kinds else None
            backfill: list[dict] = []
            if gap_reason is not None:
                backfill.append(self._gap_item_locked(gap_reason))
            for item in self.journal:
                if int(item["cursor"]["seq"]) <= start:
                    continue
                if name is not None and item.get("name") != name:
                    continue
                if kinds_set is not None and item["kind"] not in kinds_set:
                    continue
                backfill.append(item)
            sub_id = opaque_id()
            sub = Subscription(sub_id, conn, name, kinds_set, self.seq)
            self.subscriptions[sub_id] = sub
            conn.subscriptions.add(sub_id)

        def deliver_after_response():
            # The subscription response must be written before any notification.
            for item in backfill:
                if conn.closed:
                    return
                self._validate_event_item(sub_id, item)
                try:
                    conn.send_notification("events.item", {"subscriptionId": sub_id, "item": item})
                except Exception:  # noqa: BLE001
                    return
            with self.lock:
                if self.subscriptions.get(sub_id) is not sub:
                    return
                pending = list(sub.pending)
                sub.pending.clear()
                sub.ready = True
                for item in pending:
                    seq = int(item["cursor"]["seq"])
                    if seq > sub.last_seq:
                        sub.last_seq = seq
            for item in pending:
                if conn.closed:
                    return
                self._validate_event_item(sub_id, item)
                try:
                    conn.send_notification("events.item", {"subscriptionId": sub_id, "item": item})
                except Exception:  # noqa: BLE001
                    return

        conn.defer(deliver_after_response)
        return {"subscriptionId": sub_id, "head": head}

    def _events_unsubscribe(self, conn: Connection, params: dict) -> dict:
        sub_id = params["subscriptionId"]
        with self.lock:
            sub = self.subscriptions.get(sub_id)
            if sub is None or sub.conn is not conn:
                raise RpcError(MACHINE_NOT_FOUND, f"subscription not found: {sub_id}")
            self.subscriptions.pop(sub_id, None)
            conn.subscriptions.discard(sub_id)
        return {}

    def _events_query(self, conn: Connection, params: dict) -> dict:
        name = params.get("name")
        kinds = params.get("kinds")
        after = params.get("after")
        limit = params.get("limit", DEFAULT_EVENT_LIMIT)
        with self.lock:
            self._check_event_kinds_locked(kinds)
            self._trim_journal_locked()
            head = {"epoch": self.epoch, "seq": str(self.seq)}
            # without after: start at the beginning of the retained segment.
            start, gap_reason = self._resolve_after_locked(after, self.floor)
            kinds_set = set(kinds) if kinds else None
            items: list[dict] = []
            next_seq = start
            if gap_reason is not None:
                items.append(self._gap_item_locked(gap_reason))  # a gap occupies one slot
                next_seq = self.floor
            if len(items) < limit:
                for item in self.journal:
                    iseq = int(item["cursor"]["seq"])
                    if iseq <= next_seq:
                        continue
                    if len(items) >= limit:
                        break
                    if (name is None or item.get("name") == name) and (
                        kinds_set is None or item["kind"] in kinds_set
                    ):
                        items.append(item)
                    next_seq = iseq  # filtered-out positions still advance the cursor
                    if len(items) >= limit:
                        break
                if len(items) < limit:
                    next_seq = self.seq  # scanned through the head
            next_cursor = {"epoch": self.epoch, "seq": str(next_seq)}
            has_more = next_seq < self.seq
        return {"items": items, "next": next_cursor, "head": head, "hasMore": has_more}

    def _events_configure(self, conn: Connection, params: dict) -> dict:
        name = params["name"]
        with self.lock:
            self._machine_locked(name)
            previous = self.capture.get(name) or {
                "enabled": False,
                "writePrefixes": [],
                "retentionSeconds": DEFAULT_RETENTION_SECONDS,
                "captureRevision": 0,
            }
            enabled = params["enabled"]
            write_prefixes = list(params["writePrefixes"]) if "writePrefixes" in params else list(previous["writePrefixes"])
            retention = params["retentionSeconds"] if "retentionSeconds" in params else previous["retentionSeconds"]
            changed = enabled != previous["enabled"] or write_prefixes != previous["writePrefixes"]
            revision = int(previous["captureRevision"]) + (1 if changed else 0)
            policy = {
                "enabled": enabled,
                "writePrefixes": write_prefixes,
                "retentionSeconds": retention,
                "captureRevision": str(revision if revision > 0 else 1),
            }
            self.capture[name] = policy
            # tightening retention trims immediately (contiguous suffix + floor)
            self._trim_journal_locked()
            return {
                "name": name,
                "enabled": policy["enabled"],
                "writePrefixes": policy["writePrefixes"],
                "retentionSeconds": policy["retentionSeconds"],
            }

    # ================= metrics / budget =================
    def _metrics_get(self, conn: Connection, params: dict) -> dict:
        name = params["name"]
        task_id = params.get("taskId")
        with self.lock:
            machine = self._machine_locked(name)
            run_id = machine["_run_id"]
            accounting_id = machine["_tasks"].get(task_id)
            if task_id is not None and accounting_id is None:
                raise RpcError(MACHINE_NOT_FOUND, "task was not admitted in this run")
            cpu_ns = machine["_cpu_ns"] if task_id is None else 1_000_000
        counters = {
            "cpuTimeNs": str(cpu_ns),
            "retiredInstructions": "0",
            "memoryBytes": "0",
            "diskWriteBytes": "0",
            "networkRxBytes": "0",
            "networkTxBytes": "0",
        }
        if task_id is not None:
            sample = {"scope": "task", "taskId": task_id, "accountingId": accounting_id, "elapsedMs": "0", "counters": counters}
        else:
            sample = {"scope": "machine", "elapsedMs": "0", "counters": counters}
        return {"name": name, "runId": run_id, "sample": sample}

    @staticmethod
    def _budget_key(params: dict) -> tuple[str, str | None]:
        return (params["name"], params.get("taskId"))

    def _budget_set(self, conn: Connection, params: dict) -> dict:
        key = self._budget_key(params)
        with self.lock:
            machine = self._machine_locked(params["name"])
            previous = self.budgets.get(key)
            revision = int(previous["budgetRevision"]) + 1 if previous else 1
            budget = {
                "name": params["name"],
                "scope": "task" if key[1] is not None else "machine",
                "budgetRevision": str(revision),
                "limits": dict(params["limits"]),
                "action": params["action"],
            }
            if key[1] is not None:
                budget["taskId"] = key[1]
            elif budget["action"] == "pause" and self._over_cpu_budget(machine, budget):
                machine["state"] = "paused"
            self.budgets[key] = budget
            return dict(budget)

    def _budget_get(self, conn: Connection, params: dict) -> dict:
        key = self._budget_key(params)
        with self.lock:
            self._machine_locked(params["name"])
            budget = self.budgets.get(key)
            if budget is None:
                raise RpcError(MACHINE_NOT_FOUND, "budget not configured")
            return dict(budget)

    def _budget_clear(self, conn: Connection, params: dict) -> dict:
        key = self._budget_key(params)
        with self.lock:
            self._machine_locked(params["name"])
            if key not in self.budgets:
                raise RpcError(MACHINE_NOT_FOUND, "budget not configured")
            self.budgets.pop(key)
        return {"removed": True}

    @staticmethod
    def _over_cpu_budget(machine: dict, budget: dict) -> bool:
        limit = budget["limits"].get("cpuTimeNs")
        return limit is not None and machine["_cpu_ns"] > int(limit)

    def _budget_resume(self, conn: Connection, params: dict) -> dict:
        key = self._budget_key(params)
        with self.lock:
            machine = self._machine_locked(params["name"])
            budget = self.budgets.get(key)
            if key[1] is not None or machine["state"] != "paused" or (budget and self._over_cpu_budget(machine, budget)):
                raise RpcError(MACHINE_CONFLICT, "workload is not paused or still exceeds budget")
            machine["state"] = "running"
        return {"resumed": True}

    # ================= replay.* =================
    @staticmethod
    def _recording_public(record: dict) -> dict:
        return {"name": record["name"], "tag": record["tag"], "state": record["state"]}

    def _replay_record(self, conn: Connection, params: dict) -> dict:
        name, tag = params["name"], params["tag"]
        with self.lock:
            machine = self._machine_locked(name)
            if not machine["live"] or machine["cpus"] != 1 or machine["arch"] != "amd64":
                raise RpcError(MACHINE_UNSUPPORTED, "requires a single-vCPU amd64 live machine")
            if machine["state"] != "stopped" or (name, tag) in self.recordings:
                raise RpcError(MACHINE_CONFLICT, "machine active or recording already exists")
            machine["state"] = "running"
            machine["_run_id"] = opaque_id()
            machine["_cpu_ns"] = 0
            machine["_tasks"].clear()
            record = {"name": name, "tag": tag, "state": "recording"}
            self.recordings[(name, tag)] = record
            return self._recording_public(record)

    def _replay_stop(self, conn: Connection, params: dict) -> dict:
        name, tag = params["name"], params["tag"]
        with self.lock:
            self._machine_locked(name)
            record = self.recordings.get((name, tag))
            if record is None:
                raise RpcError(MACHINE_NOT_FOUND, f"recording not found: {name}/{tag}")
            if record["state"] != "recording":
                raise RpcError(MACHINE_CONFLICT, f"recording {tag} is not recording")
            record["state"] = "ready"
            return self._recording_public(record)

    def _replay_start(self, conn: Connection, params: dict) -> dict:
        name, tag, target = params["name"], params["tag"], params["target"]
        with self.lock:
            machine = self._machine_locked(name)
            record = self.recordings.get((name, tag))
            if record is None:
                raise RpcError(MACHINE_NOT_FOUND, f"recording not found: {name}/{tag}")
            if record["state"] != "ready":
                raise RpcError(MACHINE_CONFLICT, f"recording {tag} is not ready (state={record['state']})")
            if target in self.machines:
                raise RpcError(MACHINE_CONFLICT, f"target machine already exists: {target}")
            source = {k: machine[k] for k in ("arch", "cpus", "ramMiB", "image")}
            source["live"] = True
            child = self._create_child_locked(machine, target, "cold", None, source)
            return self._public(child)

    def _replay_list(self, conn: Connection, params: dict) -> dict:
        with self.lock:
            self._machine_locked(params["name"])
            records = [self._recording_public(r) for key, r in self.recordings.items() if key[0] == params["name"]]
        page, cursor = self._paginate(records, params.get("limit"), params.get("cursor"))
        result = {"recordings": page}
        if cursor is not None:
            result["cursor"] = cursor
        return result

    def _replay_drop(self, conn: Connection, params: dict) -> dict:
        name, tag = params["name"], params["tag"]
        with self.lock:
            self._machine_locked(name)
            record = self.recordings.get((name, tag))
            if record is None:
                raise RpcError(MACHINE_NOT_FOUND, f"recording not found: {name}/{tag}")
            if record["state"] == "recording":
                raise RpcError(MACHINE_CONFLICT, f"recording {tag} is active")
            self.recordings.pop((name, tag), None)
        return {"removed": True}

    # ================= fs.mount / fs.umount (workspace projection) =================
    def _fs_mount(self, conn: Connection, params: dict) -> dict:
        name = params["name"]
        path = params["path"]
        backend = params.get("backend", "auto")
        with self.lock:
            machine = self._machine_running_locked(name)
            current = self.projections.get(name)
            host_path = params.get("hostPath") or f"C:\\chrix-projection\\{name}"
            chosen_backend = "projfs" if backend in ("auto", "projfs") else "cloudfiles"
            if current is not None and current["mounted"]:
                same = current["path"] == path and current["hostPath"] == host_path and (
                    backend == "auto" or backend == current["backend"]
                )
                if not same:
                    raise RpcError(MACHINE_CONFLICT, "a different projection is already mounted; unmount first")
                chosen_backend = current["backend"]
            projection = {
                "name": name,
                "instanceId": machine["instanceId"],
                "path": path,
                "hostPath": host_path,
                "backend": chosen_backend,
                "mounted": True,
            }
            self.projections[name] = dict(projection)
            return projection

    def _fs_umount(self, conn: Connection, params: dict) -> dict:
        with self.lock:
            self._machine_locked(params["name"])
            current = self.projections.get(params["name"])
            if current is not None and current["mounted"]:
                current["mounted"] = False
            return {"mounted": False}

    # ================= session.* =================
    @staticmethod
    def _session_public(session: dict) -> dict:
        return {
            "sessionId": session["sessionId"],
            "instanceId": session["instanceId"],
            "persistentShell": session["persistentShell"],
        }

    def _session_lookup_locked(self, conn: Connection, name: str, session_id: str) -> dict:
        session = self.sessions.get((name, session_id))
        if session is None or session["conn"] is not conn or session["closed"]:
            raise RpcError(MACHINE_NOT_FOUND, f"session not found: {session_id}")
        return session

    def _session_open(self, conn: Connection, params: dict) -> dict:
        name = params["name"]
        with self.lock:
            machine = self._machine_running_locked(name)
            session_id = f"sess-{secrets.token_hex(6)}"
            session = {
                "sessionId": session_id,
                "instanceId": machine["instanceId"],
                "persistentShell": params.get("persistentShell", True),
                "conn": conn,
                "closed": False,
                "cwd": "/",
            }
            self.sessions[(name, session_id)] = session
            return self._session_public(session)

    def _session_status(self, conn: Connection, params: dict) -> dict:
        with self.lock:
            self._machine_locked(params["name"])
            session = self._session_lookup_locked(conn, params["name"], params["sessionId"])
            return self._session_public(session)

    def _session_close(self, conn: Connection, params: dict) -> dict:
        with self.lock:
            self._machine_locked(params["name"])
            session = self._session_lookup_locked(conn, params["name"], params["sessionId"])
            session["closed"] = True
            self.sessions.pop((params["name"], params["sessionId"]), None)
        return {"closed": True}

    def _session_run(self, conn: Connection, params: dict) -> dict:
        return self._session_execute(conn, params, params["argv"], None, "session.run")

    def _session_exec(self, conn: Connection, params: dict) -> dict:
        return self._session_execute(conn, params, None, params["command"], "session.exec")

    def _session_execute(self, conn: Connection, params: dict, argv, command, method_name: str) -> dict:
        name = params["name"]
        refs = self._stream_refs(method_name, params)
        self._await_streams(conn, refs)
        with self.lock:
            machine = self._machine_running_locked(name)
            session = self._session_lookup_locked(conn, name, params["sessionId"])
            run_id = machine["_run_id"]
            claimed = self._claim_streams_locked(conn, refs)
            execution = self._start_execution_locked(name, params.get("executionId"), params.get("taskId"))
        started = {"executionId": execution.execution_id}
        if execution.task_id is not None:
            started["taskId"] = execution.task_id
        self.emit("exec.started", name, started, run_id=run_id)
        exit_code = 1
        started_at = time.monotonic()
        try:
            exit_code = self._run_execution(
                argv, params.get("cwd") or session["cwd"], params.get("timeoutMs"), claimed, execution, command=command
            )
            return {"exit": exit_code, "elapsedMs": int((time.monotonic() - started_at) * 1000)}
        finally:
            self._release_claimed(claimed)
            self._finish_execution(execution, exit_code)

    # ================= shm.* =================
    def _require_shm_grant_locked(self, name: str, kind: str = "sharedMemory") -> None:
        grants = self.permissions.get(name, [])
        if not any(g.get("kind") == kind for g in grants):
            raise RpcError(MACHINE_NOT_FOUND, f"machine {name} has no {kind} grant")

    @staticmethod
    def _shm_public(region: dict) -> dict:
        return {
            "region": region["region"],
            "sizeBytes": region["sizeBytes"],
            "writable": region["writable"],
            "generation": region["generation"],
        }

    def _shm_lookup_locked(self, name: str, region: str) -> dict:
        entry = self.shm.get((name, region))
        if entry is None:
            raise RpcError(MACHINE_NOT_FOUND, f"shm region not found: {region}")
        return entry

    def _shm_create(self, conn: Connection, params: dict) -> dict:
        name = params["name"]
        region = params["region"]
        with self.lock:
            machine = self._machine_locked(name)
            self._require_shm_grant_locked(name)
            if (name, region) in self.shm:
                raise RpcError(MACHINE_CONFLICT, f"shm region already exists: {region}")
            size = params["sizeBytes"]
            entry = {
                "region": region,
                "sizeBytes": size,
                "writable": params.get("writable", True),
                "generation": 1,
                "data": bytearray(size),
                "instanceId": machine["instanceId"],
            }
            self.shm[(name, region)] = entry
            return self._shm_public(entry)

    def _shm_list(self, conn: Connection, params: dict) -> dict:
        with self.lock:
            self._machine_locked(params["name"])
            regions = [self._shm_public(r) for key, r in self.shm.items() if key[0] == params["name"]]
            return {"regions": regions}

    def _shm_stat(self, conn: Connection, params: dict) -> dict:
        with self.lock:
            self._machine_locked(params["name"])
            self._require_shm_grant_locked(params["name"])
            return self._shm_public(self._shm_lookup_locked(params["name"], params["region"]))

    def _shm_read(self, conn: Connection, params: dict) -> dict:
        name, region = params["name"], params["region"]
        offset, length = params["offsetBytes"], params["lengthBytes"]
        refs = self._stream_refs("shm.read", params)
        self._await_streams(conn, refs)
        with self.lock:
            self._machine_locked(name)
            self._require_shm_grant_locked(name)
            entry = self._shm_lookup_locked(name, region)
            if offset + length > entry["sizeBytes"]:
                raise RpcError(MACHINE_CONFLICT, "shm read exceeds the region size")
            chunk = bytes(entry["data"][offset : offset + length])
            generation = entry["generation"]
            claimed = self._claim_streams_locked(conn, refs)
        try:
            _stream, handle = claimed["streamId"]
            if handle is not None:
                try:
                    if chunk:
                        handle.write_all(chunk, timeout=30.0)
                finally:
                    try:
                        handle.close()
                    except Exception:
                        pass
            return {"bytesRead": len(chunk), "generation": generation}
        finally:
            self._release_claimed(claimed)

    def _shm_write(self, conn: Connection, params: dict) -> dict:
        name, region = params["name"], params["region"]
        offset, length = params["offsetBytes"], params["lengthBytes"]
        refs = self._stream_refs("shm.write", params)
        self._await_streams(conn, refs)
        with self.lock:
            self._machine_locked(name)
            self._require_shm_grant_locked(name)
            entry = self._shm_lookup_locked(name, region)
            if not entry["writable"]:
                raise RpcError(MACHINE_CONFLICT, "shm region is not writable")
            if offset + length > entry["sizeBytes"]:
                raise RpcError(MACHINE_CONFLICT, "shm write exceeds the region size")
            claimed = self._claim_streams_locked(conn, refs)
        try:
            _stream, handle = claimed["streamId"]
            data = b""
            if handle is not None:
                try:
                    data = self._read_all(handle)
                finally:
                    try:
                        handle.close()
                    except Exception:
                        pass
            if len(data) != length:
                raise RpcError(MACHINE_CONFLICT, f"expected {length} bytes but received {len(data)}; the region was not modified")
            with self.lock:
                entry = self._shm_lookup_locked(name, region)
                entry["data"][offset : offset + length] = data
                entry["generation"] += 1
                return {"bytesWritten": len(data), "generation": entry["generation"]}
        finally:
            self._release_claimed(claimed)

    def _shm_close(self, conn: Connection, params: dict) -> dict:
        with self.lock:
            self._machine_locked(params["name"])
            self._require_shm_grant_locked(params["name"])
            self._shm_lookup_locked(params["name"], params["region"])
            self.shm.pop((params["name"], params["region"]), None)
        return {"closed": True}

    # ================= hostCommands.* =================
    def _hostcommands_list(self, conn: Connection, params: dict) -> dict:
        with self.lock:
            self._machine_locked(params["name"])
            return {"commands": []}

    def _hostcommands_poll(self, conn: Connection, params: dict) -> dict:
        name = params["name"]
        grant_ref = params["grantRef"]
        refs = self._stream_refs("hostCommands.poll", params)
        self._await_streams(conn, refs)
        with self.lock:
            self._machine_locked(name)
            authorized = any(
                g.get("kind") == "hostCommands" and g.get("grantRef") == grant_ref
                for g in self.permissions.get(name, [])
            )
            if not authorized:
                raise RpcError(MACHINE_NOT_FOUND, f"no hostCommands binding for grantRef {grant_ref}")
            claimed = self._claim_streams_locked(conn, refs)
        try:
            _stream, handle = claimed["streamId"]
            if handle is not None:
                try:
                    handle.close()
                except Exception:
                    pass
            return {"pending": False}
        finally:
            self._release_claimed(claimed)

    def _hostcommands_reply(self, conn: Connection, params: dict) -> dict:
        with self.lock:
            self._machine_locked(params["name"])
        raise RpcError(MACHINE_NOT_FOUND, f"callback claim not found: {params['callId']}")

    # ================= guest.fetch =================
    def _guest_fetch(self, conn: Connection, params: dict) -> dict:
        name = params["name"]
        path = params["path"]
        method = params.get("method", "GET")
        stdout_id = params.get("stdout")
        stdin_id = params.get("stdin")
        refs = self._stream_refs("guest.fetch", params)
        self._await_streams(conn, refs)
        with self.lock:
            self._machine_running_locked(name)
            claimed = self._claim_streams_locked(conn, refs)
        try:
            if "stdin" in claimed and claimed["stdin"][1] is not None:
                try:
                    self._read_all(claimed["stdin"][1])
                finally:
                    try:
                        claimed["stdin"][1].close()
                    except Exception:
                        pass
            if path == "/health":
                status, status_text, body = 200, "OK", b'{"ok":true}'
            else:
                status, status_text, body = 404, "Not Found", b"not found"
            if "stdout" in claimed and claimed["stdout"][1] is not None:
                handle = claimed["stdout"][1]
                try:
                    if method != "HEAD" and body:
                        handle.write_all(body, timeout=30.0)
                finally:
                    try:
                        handle.close()
                    except Exception:
                        pass
            return {
                "status": status,
                "statusText": status_text,
                "headers": {"content-type": "application/json" if status == 200 else "text/plain"},
                "bodyBytes": len(body) if method != "HEAD" else 0,
            }
        finally:
            self._release_claimed(claimed)

    # ================= cli.invoke / mcp.open =================
    def _cli_invoke(self, conn: Connection, params: dict) -> dict:
        argv = list(params["argv"])
        selector = argv[0]
        refs = self._stream_refs("cli.invoke", params)
        self._await_streams(conn, refs)
        with self.lock:
            claimed = self._claim_streams_locked(conn, refs)
        try:
            if selector not in ("version", "help", "info"):
                raise RpcError(MACHINE_UNSUPPORTED, f"unsupported CLI selector: {selector}")
            body = b"chrix 1.0.0\n"
            for label, data in (("stdout", body), ("stderr", b"")):
                handle = claimed[label][1] if label in claimed else None
                if handle is None:
                    continue
                try:
                    if data:
                        handle.write_all(data, timeout=30.0)
                finally:
                    try:
                        handle.close()
                    except Exception:
                        pass
            if "stdin" in claimed and claimed["stdin"][1] is not None:
                try:
                    self._read_all(claimed["stdin"][1])
                finally:
                    try:
                        claimed["stdin"][1].close()
                    except Exception:
                        pass
            return {"exit": 0}
        finally:
            self._release_claimed(claimed)

    def _mcp_open(self, conn: Connection, params: dict) -> dict:
        name = params.get("name")
        refs = self._stream_refs("mcp.open", params)
        self._await_streams(conn, refs)
        with self.lock:
            if name is not None:
                self._machine_locked(name)
            claimed = self._claim_streams_locked(conn, refs)
        try:
            if claimed["stdin"][1] is not None:
                try:
                    self._read_all(claimed["stdin"][1])
                finally:
                    try:
                        claimed["stdin"][1].close()
                    except Exception:
                        pass
            if claimed["stdout"][1] is not None:
                try:
                    claimed["stdout"][1].close()
                except Exception:
                    pass
            return {"exit": 0}
        finally:
            self._release_claimed(claimed)

    def _docker_mark_ready(self, conn: Connection, params: dict) -> dict:
        cid = params["containerId"]
        if len(cid) != 64 or any(c not in "0123456789abcdef" for c in cid):
            raise RpcError(-32602, "manual readiness requires the full container ID")
        raise RpcError(MACHINE_NOT_FOUND, f"container not found: {cid}")

    # -- lifecycle --
    def start(self) -> None:
        self.log(f"listening on \\\\.\\pipe\\{self.pipe_name} with capabilities {self.capabilities}")
        threading.Thread(target=self.accept_loop, name="accept", daemon=True).start()
        threading.Thread(target=self.reaper_loop, name="reaper", daemon=True).start()

    def close(self) -> None:
        self.stopping.set()
        try:
            self.pipe_server.close()
        except Exception:
            pass
        with self.lock:
            streams = list(self.streams.values())
            connections = list(self.connections.values())
        for stream in streams:
            self.expire_stream(stream, reason="shutdown")
        for conn in connections:
            conn.close()


def _printf(fmt: str, args: list[str]) -> str:
    out = []
    i = 0
    arg_index = 0
    while i < len(fmt):
        ch = fmt[i]
        if ch == "\\" and i + 1 < len(fmt):
            nxt = fmt[i + 1]
            out.append({"n": "\n", "t": "\t", "r": "\r", "\\": "\\"}.get(nxt, "\\" + nxt))
            i += 2
            continue
        if ch == "%" and i + 1 < len(fmt):
            nxt = fmt[i + 1]
            if nxt == "%":
                out.append("%")
                i += 2
                continue
            if nxt == "s":
                out.append(args[arg_index] if arg_index < len(args) else "")
                arg_index += 1
                i += 2
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def resolve_capabilities(spec, requested: str | None) -> list[str]:
    all_caps = list(spec.all_capabilities)
    if requested is None or requested == "all":
        chosen = all_caps
    elif requested == "none" or requested == "":
        chosen = []
    else:
        chosen = [part.strip() for part in requested.split(",") if part.strip()]
    unknown = [c for c in chosen if c not in all_caps]
    if unknown:
        raise SystemExit(f"fake_server: unknown capabilities {unknown}; known: {all_caps}")
    errors = spec.capability_closure_errors(chosen)
    if errors:
        raise SystemExit("fake_server: capability closure violated: " + "; ".join(errors))
    return chosen


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--pipe", required=True, help="bare named-pipe name (without \\\\.\\pipe\\)")
    parser.add_argument("--openrpc", default=str(DEFAULT_OPENRPC), help="path to api/machine-v1/openrpc.json")
    parser.add_argument("--capabilities", default=None, help="all | none | comma-separated capability names")
    parser.add_argument("--stream-ttl-ms", type=int, default=DEFAULT_STREAM_TTL_MS, help="stream reservation TTL")
    parser.add_argument("--log", default=None, help="append server log lines to this file instead of stderr")
    args = parser.parse_args(argv)

    if args.pipe.startswith("\\\\"):
        raise SystemExit("fake_server: --pipe takes a bare name, not a full pipe path")
    spec = load_spec(args.openrpc)
    capabilities = resolve_capabilities(spec, args.capabilities)
    server = Server(spec, args.pipe, capabilities, max(50, args.stream_ttl_ms), args.log)
    server.start()
    try:
        while True:
            time.sleep(0.5)
    except KeyboardInterrupt:
        pass
    finally:
        server.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
