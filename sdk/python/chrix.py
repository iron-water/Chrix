# SPDX-License-Identifier: GPL-2.0-or-later
"""Zero-dependency Chrix Python SDK for the local Machine API v1.

The SDK talks JSON-RPC 2.0 over a Windows named pipe to the per-user Chrix
daemon (``chrix-<SID>`` by default, optionally suffixed for an isolated
``CHRIX_HOME`` root).  It never launches ``chrix.exe``, never speaks the
retired per-machine broker/MCP protocol and needs only the Python standard
library.  Contract source of truth: ``api/machine-v1/openrpc.json``.

Wire rules implemented here:
  * frame = uint32 little-endian length + UTF-8 JSON, 1..262144 bytes
  * ``initialize {major: 1}`` before any other call; capabilities are bound
    to the connection
  * ``stream.open`` reserves a single-use raw pipe; connect the returned bare
    pipe name *before* sending the operation that references the stream id
  * uploads end with client EOF, downloads end with server EOF
  * ``events.item`` notifications arrive on the control connection without
    an RPC id and are dispatched by subscription id
"""

from __future__ import annotations

import ctypes
import hashlib
import json
import logging
import os
import queue
import struct
import sys
import threading
import time
import uuid
import weakref
from collections import deque
from ctypes import wintypes
from pathlib import Path
from typing import Any, Callable, NamedTuple, Optional

__all__ = [
    "ChrixError",
    "RpcError",
    "Cancelled",
    "RateLimited",
    "NotSupportedError",
    "NotInitializedError",
    "VersionMismatchError",
    "UnsupportedError",
    "NotFoundError",
    "ConflictError",
    "InvalidParamsError",
    "InvalidRequestError",
    "MethodNotFoundError",
    "ParseError",
    "InternalError",
    "ProtocolError",
    "ConnectionClosedError",
    "ChrixTimeout",
    "MachineClient",
    "OpenedStream",
    "RawStream",
    "PtySession",
    "EventSubscription",
    "Runtime",
    "Environment",
    "ExecSession",
    "Terminal",
    "open_vm",
    "connect",
    "resolve_pipe_name",
    "default_pipe_name",
    "current_user_sid",
    "PROTOCOL_MAJOR",
    "MACHINE_PROTOCOL_MAJOR",
    "MAX_FRAME_BYTES",
]

_LOG = logging.getLogger("chrix")

PROTOCOL_MAJOR = 1
MACHINE_PROTOCOL_MAJOR = PROTOCOL_MAJOR
MAX_FRAME_BYTES = 262144
MIN_FRAME_BYTES = 1
_HEADER = struct.Struct("<I")


# ---------------------------------------------------------------------------
# errors
# ---------------------------------------------------------------------------

class ChrixError(RuntimeError):
    """Base class for every SDK failure."""


class Cancelled(ChrixError):
    """The caller asked to cancel an operation."""


class RateLimited(ChrixError):
    """Legacy compatibility error; Machine API v1 has no rate-limit code."""


class RpcError(ChrixError):
    """A JSON-RPC error response returned by the daemon."""

    def __init__(self, code: int, message: str, data: Any = None):
        self.code = int(code)
        self.message = message if isinstance(message, str) else str(message)
        self.data = data
        super().__init__(self.message)

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"{type(self).__name__}(code={self.code}, message={self.message!r}, data={self.data!r})"


class ParseError(RpcError):
    pass


class InvalidRequestError(RpcError):
    pass


class MethodNotFoundError(RpcError):
    pass


class InvalidParamsError(RpcError):
    pass


class InternalError(RpcError):
    pass


class NotInitializedError(RpcError):
    pass


class VersionMismatchError(RpcError):
    pass


class UnsupportedError(RpcError):
    pass


class NotFoundError(RpcError):
    pass


class ConflictError(RpcError):
    pass


class ProtocolError(ChrixError):
    """The peer violated framing, JSON-RPC envelope or stream rules."""


class ConnectionClosedError(ChrixError):
    """The control or data pipe is closed or could not be opened."""


class ChrixTimeout(ChrixError, TimeoutError):
    """A local wait deadline expired."""


class NotSupportedError(ChrixError):
    """A legacy bundle/CLI feature is not part of Machine API v1."""


_ERROR_TYPES = {
    -32700: ParseError,
    -32600: InvalidRequestError,
    -32601: MethodNotFoundError,
    -32602: InvalidParamsError,
    -32603: InternalError,
    -32001: NotInitializedError,
    -32002: VersionMismatchError,
    -32003: UnsupportedError,
    -32004: NotFoundError,
    -32005: ConflictError,
}


def _rpc_error_from_object(err: Any) -> RpcError:
    if not isinstance(err, dict):
        return ProtocolError(f"JSON-RPC error member must be an object, got {type(err).__name__}")
    code = err.get("code")
    if not isinstance(code, int) or isinstance(code, bool):
        return ProtocolError(f"JSON-RPC error code must be an integer: {err!r}")
    message = err.get("message")
    if not isinstance(message, str) or not message:
        return ProtocolError(f"JSON-RPC error message must be a non-empty string: {err!r}")
    data = err.get("data")
    cls = _ERROR_TYPES.get(code, RpcError)
    return cls(code, message, data)


# ---------------------------------------------------------------------------
# Win32 named pipe transport (ctypes + stdlib only)
# ---------------------------------------------------------------------------

_PIPE_PREFIXES = ("\\\\.\\pipe\\", "\\\\?\\pipe\\")
_INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

_GENERIC_READ = 0x80000000
_GENERIC_WRITE = 0x40000000
_OPEN_EXISTING = 3
_FILE_FLAG_OVERLAPPED = 0x40000000
_ERROR_FILE_NOT_FOUND = 2
_ERROR_PIPE_BUSY = 231
_ERROR_IO_PENDING = 997
_ERROR_BROKEN_PIPE = 109
_ERROR_PIPE_NOT_CONNECTED = 233
_ERROR_NO_DATA = 232
_ERROR_HANDLE_EOF = 38
_ERROR_OPERATION_ABORTED = 995
_ERROR_INVALID_HANDLE = 6
_WAIT_OBJECT_0 = 0x00000000
_WAIT_TIMEOUT = 0x00000102
_INFINITE = 0xFFFFFFFF
_EOF_ERRORS = {_ERROR_BROKEN_PIPE, _ERROR_PIPE_NOT_CONNECTED, _ERROR_NO_DATA, _ERROR_HANDLE_EOF}
_TOKEN_QUERY = 0x0008
_TOKEN_USER = 1


class _OVERLAPPED(ctypes.Structure):
    _fields_ = [
        ("Internal", ctypes.c_size_t),
        ("InternalHigh", ctypes.c_size_t),
        ("Offset", wintypes.DWORD),
        ("OffsetHigh", wintypes.DWORD),
        ("hEvent", wintypes.HANDLE),
    ]


if sys.platform == "win32":
    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)

    def _proto(dll, name, restype, argtypes):
        fn = getattr(dll, name)
        fn.restype = restype
        fn.argtypes = argtypes
        return fn

    _CreateFileW = _proto(
        _kernel32,
        "CreateFileW",
        wintypes.HANDLE,
        [
            wintypes.LPCWSTR,
            wintypes.DWORD,
            wintypes.DWORD,
            ctypes.c_void_p,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.HANDLE,
        ],
    )
    _WaitNamedPipeW = _proto(_kernel32, "WaitNamedPipeW", wintypes.BOOL, [wintypes.LPCWSTR, wintypes.DWORD])
    _ReadFile = _proto(
        _kernel32,
        "ReadFile",
        wintypes.BOOL,
        [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(_OVERLAPPED)],
    )
    _WriteFile = _proto(
        _kernel32,
        "WriteFile",
        wintypes.BOOL,
        [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(_OVERLAPPED)],
    )
    _CancelIoEx = _proto(_kernel32, "CancelIoEx", wintypes.BOOL, [wintypes.HANDLE, ctypes.c_void_p])
    _GetOverlappedResult = _proto(
        _kernel32,
        "GetOverlappedResult",
        wintypes.BOOL,
        [wintypes.HANDLE, ctypes.POINTER(_OVERLAPPED), ctypes.POINTER(wintypes.DWORD), wintypes.BOOL],
    )
    _CreateEventW = _proto(
        _kernel32, "CreateEventW", wintypes.HANDLE, [ctypes.c_void_p, wintypes.BOOL, wintypes.BOOL, wintypes.LPCWSTR]
    )
    _WaitForSingleObject = _proto(_kernel32, "WaitForSingleObject", wintypes.DWORD, [wintypes.HANDLE, wintypes.DWORD])
    _CloseHandle = _proto(_kernel32, "CloseHandle", wintypes.BOOL, [wintypes.HANDLE])
    _GetCurrentProcess = _proto(_kernel32, "GetCurrentProcess", wintypes.HANDLE, [])
    _LocalFree = _proto(_kernel32, "LocalFree", ctypes.c_void_p, [ctypes.c_void_p])
    _OpenProcessToken = _proto(
        _advapi32, "OpenProcessToken", wintypes.BOOL, [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
    )
    _GetTokenInformation = _proto(
        _advapi32,
        "GetTokenInformation",
        wintypes.BOOL,
        [wintypes.HANDLE, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)],
    )
    _ConvertSidToStringSidW = _proto(
        _advapi32, "ConvertSidToStringSidW", wintypes.BOOL, [ctypes.c_void_p, ctypes.POINTER(wintypes.LPWSTR)]
    )
else:  # pragma: no cover - the Machine API transport is Windows named pipes
    _kernel32 = _advapi32 = None
    _CreateFileW = _WaitNamedPipeW = _ReadFile = _WriteFile = None
    _CancelIoEx = _GetOverlappedResult = _CreateEventW = None
    _WaitForSingleObject = _CloseHandle = _GetCurrentProcess = _LocalFree = None
    _OpenProcessToken = _GetTokenInformation = _ConvertSidToStringSidW = None


def current_user_sid() -> str:
    """String SID (``S-1-5-21-...``) of the user running this process."""
    if sys.platform != "win32":
        raise ChrixError("the Machine API named-pipe transport requires Windows")
    token = wintypes.HANDLE()
    if not _OpenProcessToken(_GetCurrentProcess(), _TOKEN_QUERY, ctypes.byref(token)):
        raise ChrixError(f"OpenProcessToken failed (win32 {ctypes.get_last_error()})")
    try:
        size = wintypes.DWORD(0)
        _GetTokenInformation(token, _TOKEN_USER, None, 0, ctypes.byref(size))
        if size.value == 0:
            raise ChrixError(f"GetTokenInformation size probe failed (win32 {ctypes.get_last_error()})")
        buf = ctypes.create_string_buffer(size.value)
        if not _GetTokenInformation(token, _TOKEN_USER, buf, size.value, ctypes.byref(size)):
            raise ChrixError(f"GetTokenInformation failed (win32 {ctypes.get_last_error()})")
        sid_ptr = ctypes.c_void_p.from_buffer(buf).value  # TOKEN_USER.User.Sid
        text = wintypes.LPWSTR()
        if not _ConvertSidToStringSidW(sid_ptr, ctypes.byref(text)):
            raise ChrixError(f"ConvertSidToStringSidW failed (win32 {ctypes.get_last_error()})")
        try:
            return str(text.value)
        finally:
            _LocalFree(text)
    finally:
        _CloseHandle(token)


def _normalize_pipe_name(name: str) -> str:
    if not isinstance(name, str):
        raise ValueError("pipe name must be a string")
    text = name.strip()
    for prefix in _PIPE_PREFIXES:
        if text.startswith(prefix):
            text = text[len(prefix):]
            break
    if not text or len(text) > 256:
        raise ValueError(f"invalid named pipe name: {name!r}")
    if any(ch in text for ch in ("\\", "/", "\0")) or any(ord(ch) < 32 or ord(ch) == 127 for ch in text):
        raise ValueError(f"invalid named pipe name: {name!r}")
    return text


def _home_suffix(root: str) -> str:
    """SHA-256 suffix rule shared with the CLI daemon pipe name.

    Absolute canonical root (backslashes normalized), trailing slashes
    removed, uppercased, UTF-8 encoded, SHA-256, first 16 lowercase hex.
    """
    canonical = os.path.abspath(root).rstrip("\\/").upper()
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    return digest[:16]


def default_pipe_name(home: Optional[str] = None) -> str:
    """Resolve the daemon pipe name from ``CHRIX_PIPE`` / ``CHRIX_HOME``.

    An explicit non-blank ``CHRIX_PIPE`` is used verbatim (explicit isolation,
    no suffix), matching the CLI daemon and the other SDKs.  Otherwise the base
    is ``chrix-<current user SID>``; when a ``CHRIX_HOME`` root is set (or
    ``home`` is passed), ``-<sha256 prefix>`` is appended.
    """
    configured = (os.environ.get("CHRIX_PIPE") or "").strip()
    if configured:
        return _normalize_pipe_name(configured)
    base = "chrix-" + current_user_sid()
    root = home if home is not None else os.environ.get("CHRIX_HOME")
    if root is not None and str(root).strip() != "":
        base = f"{base}-{_home_suffix(str(root))}"
    return base


def resolve_pipe_name(pipe_name: Optional[str] = None, home: Optional[str] = None) -> str:
    """Return the bare pipe name to connect to (explicit override wins)."""
    if pipe_name is not None:
        return _normalize_pipe_name(pipe_name)
    return default_pipe_name(home)


def _full_pipe_name(name: str) -> str:
    return "\\\\.\\pipe\\" + name


class _PipeConnection:
    """Duplex byte-mode named-pipe client with overlapped I/O and timeouts."""

    def __init__(self, name: str, *, timeout: float = 10.0):
        if sys.platform != "win32":
            raise ChrixError("the Machine API named-pipe transport requires Windows")
        self.name = _normalize_pipe_name(name)
        self.full_name = _full_pipe_name(self.name)
        self._write_lock = threading.Lock()
        self._close_lock = threading.Lock()
        self._closed = False
        self._handle = self._connect(self.name, timeout)

    @staticmethod
    def _connect(name: str, timeout: float) -> int:
        full = _full_pipe_name(name)
        deadline = time.monotonic() + max(0.0, float(timeout))
        while True:
            h = _CreateFileW(
                full,
                _GENERIC_READ | _GENERIC_WRITE,
                0,
                None,
                _OPEN_EXISTING,
                _FILE_FLAG_OVERLAPPED,
                None,
            )
            if h and h != _INVALID_HANDLE_VALUE:
                return int(h)
            err = ctypes.get_last_error()
            if err not in (_ERROR_FILE_NOT_FOUND, _ERROR_PIPE_BUSY):
                raise ConnectionClosedError(f"cannot connect to {full} (win32 {err})")
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise ChrixTimeout(f"timed out connecting to {full} after {timeout}s (win32 {err})")
            if err == _ERROR_PIPE_BUSY:
                _WaitNamedPipeW(full, max(1, int(min(remaining, 0.2) * 1000)))
            else:
                time.sleep(min(remaining, 0.02))

    @property
    def closed(self) -> bool:
        return self._closed

    def _overlapped(self, issue, timeout: Optional[float]):
        ov = _OVERLAPPED()
        ev = _CreateEventW(None, True, False, None)
        if not ev:
            raise ChrixError(f"CreateEventW failed (win32 {ctypes.get_last_error()})")
        try:
            ov.hEvent = ev
            transferred = wintypes.DWORD(0)
            ok = issue(ctypes.byref(ov), ctypes.byref(transferred))
            if ok:
                return True, transferred.value, 0
            err = ctypes.get_last_error()
            if err != _ERROR_IO_PENDING:
                return False, 0, err
            wait_ms = _INFINITE if timeout is None else max(0, int(timeout * 1000))
            waited = _WaitForSingleObject(ev, wait_ms)
            if waited == _WAIT_OBJECT_0:
                if _GetOverlappedResult(self._handle, ctypes.byref(ov), ctypes.byref(transferred), False):
                    return True, transferred.value, 0
                return False, 0, ctypes.get_last_error()
            if waited == _WAIT_TIMEOUT:
                _CancelIoEx(self._handle, ctypes.byref(ov))
                if _GetOverlappedResult(self._handle, ctypes.byref(ov), ctypes.byref(transferred), True):
                    return True, transferred.value, 0
                return False, 0, _WAIT_TIMEOUT
            return False, 0, ctypes.get_last_error()
        finally:
            _CloseHandle(ev)

    def read_some(self, max_bytes: int, timeout: Optional[float] = None) -> bytes:
        """Read 1..max_bytes; returns b'' on EOF or when the pipe is closed."""
        if max_bytes <= 0 or self._closed:
            return b""
        buf = ctypes.create_string_buffer(max_bytes)

        def issue(ov, count):
            return _ReadFile(self._handle, ctypes.cast(buf, ctypes.c_void_p), max_bytes, count, ov)

        ok, n, err = self._overlapped(issue, timeout)
        if ok:
            return buf.raw[:n]
        if err in _EOF_ERRORS or err == _ERROR_OPERATION_ABORTED or self._closed:
            return b""
        if err == _ERROR_INVALID_HANDLE:
            return b""
        if err == _WAIT_TIMEOUT:
            raise ChrixTimeout(f"read timed out after {timeout}s")
        raise ConnectionClosedError(f"ReadFile failed (win32 {err})")

    def read_exact(self, n: int, timeout: Optional[float] = None) -> Optional[bytes]:
        """Read exactly n bytes; returns None on clean EOF before any byte."""
        deadline = None if timeout is None else time.monotonic() + timeout
        out = bytearray()
        while len(out) < n:
            remaining = None if deadline is None else max(0.0, deadline - time.monotonic())
            if remaining is not None and remaining <= 0:
                raise ChrixTimeout(f"read_exact({n}) timed out after {timeout}s")
            chunk = self.read_some(n - len(out), remaining)
            if not chunk:
                if not out:
                    return None
                raise ProtocolError(f"truncated frame: EOF after {len(out)} of {n} bytes")
            out.extend(chunk)
        return bytes(out)

    def write_all(self, data: bytes, timeout: Optional[float] = None) -> None:
        if self._closed:
            raise ConnectionClosedError("pipe is closed")
        view = memoryview(data)
        deadline = None if timeout is None else time.monotonic() + timeout
        with self._write_lock:
            while view:
                chunk = bytes(view)
                buf = (ctypes.c_char * len(chunk)).from_buffer_copy(chunk)

                def issue(ov, count, _buf=buf, _len=len(chunk)):
                    return _WriteFile(self._handle, ctypes.cast(_buf, ctypes.c_void_p), _len, count, ov)

                remaining = None if deadline is None else max(0.0, deadline - time.monotonic())
                if remaining is not None and remaining <= 0:
                    raise ChrixTimeout(f"write_all({len(data)}) timed out after {timeout}s")
                ok, n, err = self._overlapped(issue, remaining)
                if not ok:
                    if err == _WAIT_TIMEOUT:
                        raise ChrixTimeout(f"write timed out after {timeout}s")
                    if err in _EOF_ERRORS or err == _ERROR_OPERATION_ABORTED or self._closed:
                        raise ConnectionClosedError("peer closed the pipe")
                    raise ConnectionClosedError(f"WriteFile failed (win32 {err})")
                if n == 0:
                    raise ConnectionClosedError("WriteFile wrote 0 bytes")
                view = view[n:]

    def close(self) -> None:
        with self._close_lock:
            if self._closed:
                return
            self._closed = True
        try:
            _CancelIoEx(self._handle, None)
        except Exception:
            pass
        try:
            _CloseHandle(self._handle)
        except Exception:
            pass


def _encode_frame(obj: Any) -> bytes:
    try:
        payload = json.dumps(obj, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ProtocolError(f"request is not valid JSON: {exc}") from None
    if not (MIN_FRAME_BYTES <= len(payload) <= MAX_FRAME_BYTES):
        raise ProtocolError(
            f"frame payload is {len(payload)} bytes; the limit is {MIN_FRAME_BYTES}..{MAX_FRAME_BYTES}"
        )
    return _HEADER.pack(len(payload)) + payload


def _read_frame(conn: _PipeConnection) -> Optional[bytes]:
    head = conn.read_exact(4, timeout=None)
    if head is None:
        return None
    (length,) = _HEADER.unpack(head)
    if length < MIN_FRAME_BYTES or length > MAX_FRAME_BYTES:
        raise ProtocolError(f"invalid frame length {length}")
    payload = conn.read_exact(length, timeout=None)
    if payload is None:
        raise ProtocolError("truncated frame payload")
    return payload


# ---------------------------------------------------------------------------
# Machine API capability table (client-side early check; server is authoritative)
# ---------------------------------------------------------------------------

_METHOD_REQUIRES: dict[str, tuple[str, ...]] = {
    "exec.spawn": ("execAsync",),
    "exec.wait": ("execAsync",),
    "exec.signal": ("execAsync",),
    "pty.open": ("pty",),
    "pty.resize": ("pty",),
    "pty.close": ("pty",),
    "fs.stat": ("guestFs",),
    "fs.list": ("guestFs",),
    "fs.read": ("guestFs",),
    "fs.write": ("guestFs",),
    "snapshot.checkpoint": ("snapshots",),
    "snapshot.list": ("snapshots",),
    "snapshot.fork": ("snapshots",),
    "snapshot.restore": ("snapshots",),
    "snapshot.drop": ("snapshots",),
    "snapshot.tree": ("snapshots",),
    "share.add": ("hostShares",),
    "share.list": ("hostShares",),
    "share.remove": ("hostShares",),
    "port.publish": ("portForward",),
    "port.list": ("portForward",),
    "port.unpublish": ("portForward",),
    "permissions.get": ("hostPermissions",),
    "permissions.configure": ("hostPermissions",),
    "fs.mount": ("workspaceProjection",),
    "fs.umount": ("workspaceProjection",),
    "guest.fetch": ("guestFetch",),
    "shm.list": ("shm",),
    "shm.create": ("shm",),
    "shm.stat": ("shm",),
    "shm.read": ("shm",),
    "shm.write": ("shm",),
    "shm.close": ("shm",),
    "hostCommands.list": ("hostCommands",),
    "hostCommands.poll": ("hostCommands",),
    "hostCommands.reply": ("hostCommands",),
    "session.open": ("execSessions",),
    "session.status": ("execSessions",),
    "session.exec": ("execSessions",),
    "session.run": ("execSessions",),
    "session.close": ("execSessions",),
    "cli.invoke": ("cliCompat",),
    "mcp.open": ("mcpCompat",),
    "image.list": ("imageCatalog",),
    "image.get": ("imageCatalog",),
    "docker.template.markReady": ("dockerIsolated",),
    "wayland.status": ("wayland",),
    "wayland.configure": ("wayland",),
    "events.subscribe": ("events",),
    "events.unsubscribe": ("events",),
    "events.query": ("events",),
    "events.configure": ("kernelEvents",),
    "metrics.get": ("resourceBudgets",),
    "budget.set": ("resourceBudgets",),
    "budget.get": ("resourceBudgets",),
    "budget.clear": ("resourceBudgets",),
    "budget.resume": ("resourceBudgets",),
    "replay.record": ("replay",),
    "replay.stop": ("replay",),
    "replay.start": ("replay",),
    "replay.list": ("replay",),
    "replay.drop": ("replay",),
}

_METHOD_CONDITIONS: dict[str, tuple[dict[str, Any], ...]] = {
    "machine.create": (
        {"param": "arch", "equals": "arm64", "requires": ("arch.arm64",)},
        {"param": "live", "equals": True, "requires": ("liveFork",)},
    ),
    "machine.configure": ({"param": "live", "equals": True, "requires": ("liveFork",)},),
    "snapshot.checkpoint": ({"param": "kind", "equals": "live", "requires": ("liveFork",)},),
    "snapshot.fork": ({"param": "kind", "equals": "live", "requires": ("liveFork",)},),
    "image.list": ({"param": "arch", "equals": "arm64", "requires": ("arch.arm64",)},),
    "image.get": ({"param": "arch", "equals": "arm64", "requires": ("arch.arm64",)},),
    "docker.containers": (
        {"param": "mode", "equals": "engine", "requires": ("dockerEngine",)},
        {"param": "mode", "equals": "isolated", "requires": ("dockerIsolated",)},
    ),
}

_EVENT_KIND_CAPABILITIES = {
    "kernel.exec": "kernelEvents",
    "kernel.fileWrite": "kernelEvents",
    "kernel.connect": "kernelEvents",
    "meter.sample": "resourceBudgets",
    "budget.exceeded": "resourceBudgets",
    "budget.unavailable": "resourceBudgets",
}


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def _opt(**kwargs: Any) -> dict[str, Any]:
    return {key: value for key, value in kwargs.items() if value is not None}


def _as_bytes(data: Any) -> bytes:
    if isinstance(data, bytes):
        return data
    if isinstance(data, (bytearray, memoryview)):
        return bytes(data)
    raise TypeError("binary data must be bytes-like")


def _new_execution_id() -> str:
    return "py-" + uuid.uuid4().hex


class _Pending:
    __slots__ = ("event", "result", "error")

    def __init__(self) -> None:
        self.event = threading.Event()
        self.result: Any = None
        self.error: Optional[BaseException] = None


# ---------------------------------------------------------------------------
# raw streams
# ---------------------------------------------------------------------------

class RawStream:
    """A connected single-use raw pipe created by :meth:`MachineClient.open_stream`.

    ``upload`` streams accept :meth:`write` and end with client EOF when
    :meth:`close` is called; ``download`` streams end with server EOF
    (``read_some``/``read`` return ``b''``).
    """

    def __init__(self, client: "MachineClient", stream_id: str, pipe_name: str, direction: str, connection: _PipeConnection):
        self._client = client
        self.stream_id = stream_id
        self.pipe_name = pipe_name
        self.direction = direction
        self._conn = connection
        self._closed = False
        self._lock = threading.Lock()

    @property
    def closed(self) -> bool:
        return self._closed or self._conn.closed

    def _check_open(self) -> None:
        if self.closed:
            raise ConnectionClosedError("stream is closed")

    def write(self, data: Any) -> int:
        self._check_open()
        if self.direction != "upload":
            raise ChrixError(f"stream {self.stream_id} is {self.direction}; cannot write")
        raw = _as_bytes(data)
        if raw:
            self._conn.write_all(raw, timeout=None)
        return len(raw)

    def read_some(self, max_bytes: int = 65536, timeout: Optional[float] = None) -> bytes:
        self._check_open()
        if self.direction != "download":
            raise ChrixError(f"stream {self.stream_id} is {self.direction}; cannot read")
        if max_bytes <= 0:
            return b""
        return self._conn.read_some(max_bytes, timeout)

    def read(self, size: int = -1, timeout: Optional[float] = None) -> bytes:
        self._check_open()
        if self.direction != "download":
            raise ChrixError(f"stream {self.stream_id} is {self.direction}; cannot read")
        if size is None or size < 0:
            chunks: list[bytes] = []
            while True:
                chunk = self._conn.read_some(65536, timeout)
                if not chunk:
                    break
                chunks.append(chunk)
            return b"".join(chunks)
        out = bytearray()
        while len(out) < size:
            chunk = self._conn.read_some(size - len(out), timeout)
            if not chunk:
                break
            out.extend(chunk)
        return bytes(out)

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
        self._conn.close()

    def __enter__(self) -> "RawStream":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()


class OpenedStream(NamedTuple):
    stream_id: str
    stream: RawStream


def _pump_read(
    stream: RawStream, box: Optional[bytearray], errors: list[BaseException],
    sink: Optional[Callable[[bytes], None]] = None,
) -> None:
    try:
        while True:
            chunk = stream.read_some(65536, None)
            if not chunk:
                break
            if box is not None:
                box.extend(chunk)
            if sink is not None:
                try:
                    sink(chunk)
                except BaseException as exc:
                    # A failed consumer must not leave the guest blocked on a
                    # full pipe. Drain to EOF and surface the original error.
                    errors.append(exc)
                    sink = None
    except BaseException as exc:  # noqa: BLE001 - surfaced by the caller
        errors.append(exc)
    finally:
        try:
            stream.close()
        except Exception:
            pass


def _pump_write(stream: RawStream, data: bytes, errors: list[BaseException]) -> None:
    try:
        if data:
            stream.write(data)
    except BaseException as exc:  # noqa: BLE001 - surfaced by the caller
        errors.append(exc)
    finally:
        try:
            stream.close()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# MachineClient
# ---------------------------------------------------------------------------

class MachineClient:
    """Thread-safe Machine API v1 client bound to one control pipe.

    Call :meth:`connect` (or the module-level :func:`connect`) to open the pipe
    and complete the ``initialize {major: 1}`` handshake.  Multiple threads may
    issue :meth:`call` concurrently; responses are matched by id and
    ``events.item`` notifications are dispatched by subscription id.
    """

    def __init__(self, connection: _PipeConnection, *, default_timeout: Optional[float] = 60.0, pipe_name: Optional[str] = None):
        self._conn = connection
        self._default_timeout = default_timeout
        self.pipe_name = pipe_name or connection.name
        self._lock = threading.Lock()
        self._closed = False
        self._close_started = False
        self._failure: Optional[BaseException] = None
        self._next_id = 0
        self._pending: dict[int, _Pending] = {}
        self._initialized = False
        self._major: Optional[int] = None
        self._capabilities: frozenset[str] = frozenset()
        self._sub_lock = threading.Lock()
        self._subscriptions: dict[str, EventSubscription] = {}
        self._orphan_events: dict[str, deque] = {}
        self._streams_lock = threading.Lock()
        self._streams: "weakref.WeakSet[RawStream]" = weakref.WeakSet()
        self._handler_lock = threading.Lock()
        self._notification_handlers: list[Callable[[str, dict], Any]] = []
        self._handler_errors: list[BaseException] = []
        self._notify_queue: "queue.Queue[Optional[tuple[str, dict]]]" = queue.Queue()
        self._reader: Optional[threading.Thread] = None
        self._notifier: Optional[threading.Thread] = None
        self._cancel_client: Optional["MachineClient"] = None
        self._cancel_lock = threading.Lock()

    # -- construction / lifecycle --
    @classmethod
    def connect(
        cls,
        pipe_name: Optional[str] = None,
        *,
        timeout: Optional[float] = 60.0,
        connect_timeout: float = 10.0,
        initialize: bool = True,
        major: int = PROTOCOL_MAJOR,
    ) -> "MachineClient":
        """Connect to the daemon pipe and (by default) complete the handshake."""
        name = resolve_pipe_name(pipe_name)
        connection = _PipeConnection(name, timeout=connect_timeout)
        client = cls(connection, default_timeout=timeout, pipe_name=name)
        client._start_threads()
        try:
            if initialize:
                client.initialize(major, timeout=timeout if timeout is not None else connect_timeout)
        except BaseException:
            client.close()
            raise
        return client

    def _start_threads(self) -> None:
        self._reader = threading.Thread(target=self._reader_loop, name="chrix-machine-reader", daemon=True)
        self._reader.start()
        self._notifier = threading.Thread(target=self._notify_loop, name="chrix-machine-notifier", daemon=True)
        self._notifier.start()

    @property
    def closed(self) -> bool:
        return self._closed or self._close_started

    @property
    def initialized(self) -> bool:
        return self._initialized

    @property
    def major(self) -> Optional[int]:
        return self._major

    @property
    def capabilities(self) -> frozenset[str]:
        return self._capabilities

    def has_capability(self, name: str) -> bool:
        return name in self._capabilities

    supports = has_capability

    def supports_event_kind(self, kind: str) -> bool:
        required = _EVENT_KIND_CAPABILITIES.get(kind)
        return required is None or required in self._capabilities

    def require_capability(self, *names: str) -> None:
        missing = [name for name in names if name not in self._capabilities]
        if missing:
            raise UnsupportedError(-32003, "server does not declare required capability: " + ", ".join(missing))

    def _closed_error(self) -> BaseException:
        if self._failure is not None:
            return self._failure
        return ConnectionClosedError("daemon connection is closed")

    def initialize(self, major: int = PROTOCOL_MAJOR, *, timeout: Optional[float] = None) -> dict[str, Any]:
        """Send ``initialize``; ``major: 1`` is required by Machine API v1."""
        if not isinstance(major, int) or isinstance(major, bool) or major < 0:
            raise ValueError("major must be a non-negative integer")
        result = self._request("initialize", {"major": major}, timeout=timeout if timeout is not None else self._default_timeout)
        if not isinstance(result, dict) or result.get("major") != PROTOCOL_MAJOR:
            raise ProtocolError("initialize result does not negotiate Machine API major 1")
        caps = result.get("capabilities")
        if not isinstance(caps, list) or any(not isinstance(c, str) or not c for c in caps) or len(set(caps)) != len(caps):
            raise ProtocolError("initialize capabilities must be unique non-empty strings")
        frozen = frozenset(caps)
        with self._lock:
            if not self._initialized:
                self._initialized = True
                self._major = PROTOCOL_MAJOR
                self._capabilities = frozen
            elif frozen != self._capabilities:
                raise ProtocolError("repeated initialize returned different capabilities")
        return {"major": PROTOCOL_MAJOR, "capabilities": list(caps)}

    # -- capability gate --
    def _check_requirements(self, method: str, params: dict[str, Any]) -> None:
        required = _METHOD_REQUIRES.get(method)
        if required:
            missing = [cap for cap in required if cap not in self._capabilities]
            if missing:
                raise UnsupportedError(-32003, f"{method} requires capability: {', '.join(missing)}")
        for condition in _METHOD_CONDITIONS.get(method, ()):
            value = params.get(condition["param"])
            equals = condition["equals"]
            matched = (value is True) if equals is True else (value == equals)
            if matched:
                missing = [cap for cap in condition["requires"] if cap not in self._capabilities]
                if missing:
                    raise UnsupportedError(
                        -32003,
                        f"{method} {condition['param']}={condition['equals']!r} requires capability: {', '.join(missing)}",
                    )
        if method in ("events.subscribe", "events.query"):
            kinds = params.get("kinds")
            if isinstance(kinds, (list, tuple)):
                missing = sorted({
                    _EVENT_KIND_CAPABILITIES[kind]
                    for kind in kinds
                    if isinstance(kind, str)
                    and kind in _EVENT_KIND_CAPABILITIES
                    and _EVENT_KIND_CAPABILITIES[kind] not in self._capabilities
                })
                if missing:
                    raise UnsupportedError(-32003, f"{method} event kinds require capability: {', '.join(missing)}")

    # -- wire request/response --
    def call(
        self,
        method: str,
        parameters: Optional[dict[str, Any]] = None,
        *,
        timeout: Optional[float] = None,
        cancel: Optional[threading.Event] = None,
    ) -> Any:
        """Invoke one Machine API method and return its ``result`` value."""
        if not isinstance(method, str) or not method:
            raise ValueError("method must be a non-empty string")
        if parameters is None:
            params: dict[str, Any] = {}
        elif isinstance(parameters, dict):
            params = parameters
        else:
            raise ValueError("parameters must be a JSON object (dict) or None")
        if method == "initialize":
            major = params.get("major")
            if not isinstance(major, int) or isinstance(major, bool):
                raise ValueError("initialize requires an integer major")
            return self.initialize(major, timeout=timeout)
        if not self._initialized:
            raise NotInitializedError(-32001, "connection is not initialized; call initialize() first")
        if self.closed:
            raise self._closed_error()
        self._check_requirements(method, params)
        return self._request(method, params, timeout=timeout, cancel=cancel)

    def _request(
        self,
        method: str,
        params: dict[str, Any],
        *,
        timeout: Optional[float] = None,
        cancel: Optional[threading.Event] = None,
    ) -> Any:
        wait_timeout = self._default_timeout if timeout is None else timeout
        if wait_timeout is not None and wait_timeout <= 0:
            raise ValueError("timeout must be positive or None")
        with self._lock:
            if self._closed or self._close_started:
                raise self._closed_error()
            self._next_id += 1
            request_id = self._next_id
            pending = _Pending()
            self._pending[request_id] = pending
        message = {"jsonrpc": "2.0", "id": request_id, "method": method, "params": params}
        try:
            frame = _encode_frame(message)
            self._conn.write_all(frame, timeout=wait_timeout)
        except BaseException:
            with self._lock:
                self._pending.pop(request_id, None)
            raise
        deadline = None if wait_timeout is None else time.monotonic() + wait_timeout
        try:
            while True:
                if pending.event.is_set():
                    break
                if cancel is not None and cancel.is_set():
                    raise Cancelled(f"{method} cancelled by caller")
                if deadline is None:
                    slice_wait = None if cancel is None else 0.05
                else:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise ChrixTimeout(f"{method} timed out after {wait_timeout}s")
                    slice_wait = remaining if cancel is None else min(remaining, 0.05)
                pending.event.wait(slice_wait)
        finally:
            with self._lock:
                self._pending.pop(request_id, None)
        if pending.error is not None:
            raise pending.error
        return pending.result

    # -- reader / dispatcher --
    def _reader_loop(self) -> None:
        failure: Optional[BaseException] = None
        try:
            while True:
                payload = _read_frame(self._conn)
                if payload is None:
                    break
                try:
                    text = payload.decode("utf-8")
                    message = json.loads(text)
                except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                    raise ProtocolError(f"invalid server frame: {exc}") from None
                if not isinstance(message, dict):
                    raise ProtocolError("server frame must be a JSON object")
                self._dispatch_message(message)
        except BaseException as exc:  # noqa: BLE001 - reported to pending callers
            failure = exc
        finally:
            self._on_reader_closed(failure)

    def _dispatch_message(self, message: dict[str, Any]) -> None:
        if message.get("jsonrpc") != "2.0":
            raise ProtocolError("server frame is not JSON-RPC 2.0")
        if "method" in message and "id" not in message:
            self._handle_notification(message)
            return
        if "id" not in message:
            raise ProtocolError("server frame has neither an id nor a notification method")
        has_result = "result" in message
        has_error = "error" in message
        if has_result == has_error:
            raise ProtocolError("server response must carry exactly one of result/error")
        request_id = message["id"]
        if isinstance(request_id, bool) or not isinstance(request_id, (int, str)):
            raise ProtocolError(f"server response id has an invalid type: {request_id!r}")
        with self._lock:
            pending = self._pending.pop(request_id, None)
        if pending is None:
            return  # late response for an abandoned request
        if has_error:
            error = _rpc_error_from_object(message["error"])
            if isinstance(error, ProtocolError):
                raise error
            pending.error = error
        else:
            pending.result = message["result"]
        pending.event.set()

    def _handle_notification(self, message: dict[str, Any]) -> None:
        method = message.get("method")
        if not isinstance(method, str) or not method:
            raise ProtocolError("notification method must be a non-empty string")
        params = message.get("params", {})
        if params is None:
            params = {}
        if not isinstance(params, dict):
            raise ProtocolError("notification params must be an object")
        if method == "events.item":
            sub_id = params.get("subscriptionId")
            item = params.get("item")
            if isinstance(sub_id, str) and isinstance(item, dict):
                with self._sub_lock:
                    sub = self._subscriptions.get(sub_id)
                    if sub is not None:
                        sub._push(item)
                    else:
                        bucket = self._orphan_events.get(sub_id)
                        if bucket is None:
                            bucket = deque(maxlen=1024)
                            self._orphan_events[sub_id] = bucket
                        bucket.append(item)
        try:
            self._notify_queue.put_nowait((method, params))
        except Exception:
            pass

    def _notify_loop(self) -> None:
        while True:
            entry = self._notify_queue.get()
            if entry is None:
                return
            method, params = entry
            with self._handler_lock:
                handlers = list(self._notification_handlers)
            for handler in handlers:
                try:
                    handler(method, params)
                except Exception as exc:  # noqa: BLE001 - handlers must not kill the reader
                    _LOG.warning("notification handler failed: %s", exc)
                    with self._handler_lock:
                        self._handler_errors.append(exc)
                        if len(self._handler_errors) > 64:
                            del self._handler_errors[:-64]

    def _on_reader_closed(self, failure: Optional[BaseException]) -> None:
        if failure is None:
            error: BaseException = ConnectionClosedError("daemon closed the connection")
        elif isinstance(failure, ChrixError):
            error = failure
        else:
            error = ConnectionClosedError(f"daemon connection failed: {failure}")
        with self._lock:
            self._closed = True
            if self._failure is None:
                self._failure = error
            pending = list(self._pending.values())
            self._pending.clear()
        for item in pending:
            item.error = error
            item.event.set()
        with self._sub_lock:
            subs = list(self._subscriptions.values())
        for sub in subs:
            sub._mark_closed()
        try:
            self._notify_queue.put_nowait(None)
        except Exception:
            pass

    # -- notifications --
    def add_notification_handler(self, handler: Callable[[str, dict], Any]) -> Callable[[str, dict], Any]:
        if not callable(handler):
            raise TypeError("notification handler must be callable")
        with self._handler_lock:
            if handler not in self._notification_handlers:
                self._notification_handlers.append(handler)
        return handler

    def remove_notification_handler(self, handler: Callable[[str, dict], Any]) -> bool:
        with self._handler_lock:
            try:
                self._notification_handlers.remove(handler)
                return True
            except ValueError:
                return False

    @property
    def notification_handler_errors(self) -> list[BaseException]:
        with self._handler_lock:
            return list(self._handler_errors)

    # -- streams --
    def open_stream(
        self,
        direction: str,
        *,
        timeout: Optional[float] = None,
        connect_timeout: float = 10.0,
    ) -> OpenedStream:
        """Reserve a raw stream and connect its pipe *before* returning.

        The caller must send the operation referencing ``stream_id`` next.
        Uploads end with client EOF (``stream.close()``); downloads end with
        server EOF.
        """
        if direction not in ("upload", "download"):
            raise ValueError("direction must be 'upload' or 'download'")
        result = self.call("stream.open", {"direction": direction}, timeout=timeout)
        if not isinstance(result, dict):
            raise ProtocolError("stream.open result must be an object")
        stream_id = result.get("streamId")
        pipe_name = result.get("pipeName")
        if not isinstance(stream_id, str) or not stream_id or not isinstance(pipe_name, str) or not pipe_name:
            raise ProtocolError("stream.open result must carry streamId and pipeName")
        if "\\" in pipe_name or "/" in pipe_name:
            raise ProtocolError(f"stream pipeName must be a bare pipe name: {pipe_name!r}")
        try:
            connection = _PipeConnection(pipe_name, timeout=connect_timeout)
        except BaseException:
            try:
                self.call("stream.close", {"streamId": stream_id}, timeout=min(5.0, connect_timeout))
            except ChrixError:
                pass
            raise
        stream = RawStream(self, stream_id, pipe_name, direction, connection)
        with self._streams_lock:
            self._streams.add(stream)
        return OpenedStream(stream_id, stream)

    def stream_close(self, stream_id: str, *, timeout: Optional[float] = None) -> dict[str, Any]:
        return self.call("stream.close", {"streamId": stream_id}, timeout=timeout)

    # -- stream-carrying operations --
    def _call_with_streams(
        self,
        method: str,
        params: Optional[dict[str, Any]] = None,
        *,
        streams: Optional[dict[str, tuple[str, Optional[bytes]]]] = None,
        sinks: Optional[dict[str, Callable[[bytes], None]]] = None,
        timeout: Optional[float] = None,
        cancel: Optional[threading.Event] = None,
        cancel_params: Optional[dict[str, Any]] = None,
        raise_on_cancel: bool = False,
    ) -> tuple[Any, dict[str, bytes], Optional[bool]]:
        """Invoke a stream-carrying method while pumping its raw pipes.

        ``streams`` maps the wire parameter name to ``(direction, data)``;
        upload entries carry optional bytes, download entries must pass None.
        Returns ``(result, downloaded_bytes_by_param, cancel_ack)``.
        """
        base_params = dict(params or {})
        stream_specs = dict(streams or {})
        if not self._initialized:
            raise NotInitializedError(-32001, "connection is not initialized; call initialize() first")
        if self.closed:
            raise self._closed_error()
        # Gate on declared capabilities before opening any raw stream.
        self._check_requirements(method, base_params)
        opened: dict[str, tuple[str, RawStream]] = {}
        threads: list[threading.Thread] = []
        errors: list[BaseException] = []
        outputs: dict[str, bytearray] = {}
        result: Any = None
        error: Optional[BaseException] = None
        cancelled = False
        cancel_ack: Optional[bool] = None
        cancel_done = False
        failed = True
        try:
            if cancel is not None and cancel.is_set():
                raise Cancelled("operation cancelled before start")
            for param, (direction, data) in stream_specs.items():
                if direction not in ("upload", "download"):
                    raise ValueError(f"invalid stream direction {direction!r}")
                if direction == "download" and data is not None:
                    raise ValueError("download streams cannot carry upload data")
                opened_stream = self.open_stream(direction, timeout=timeout)
                opened[param] = (opened_stream.stream_id, opened_stream.stream)
                base_params[param] = opened_stream.stream_id
                if cancel_params is not None and cancel is not None and cancel.is_set():
                    raise Cancelled("execution cancelled while opening streams")
            for param, (_stream_id, stream) in opened.items():
                direction, data = stream_specs[param]
                if direction == "upload":
                    thread = threading.Thread(
                        target=_pump_write,
                        args=(stream, data or b"", errors),
                        name=f"chrix-upload-{param}",
                        daemon=True,
                    )
                else:
                    sink = sinks.get(param) if sinks else None
                    # Streaming and capture are alternatives for each pipe.
                    box = None if sink is not None else bytearray()
                    if box is not None:
                        outputs[param] = box
                    thread = threading.Thread(
                        target=_pump_read,
                        args=(stream, box, errors, sink),
                        name=f"chrix-download-{param}",
                        daemon=True,
                    )
                thread.start()
                threads.append(thread)
            done = threading.Event()
            box_result: dict[str, Any] = {}

            def invoke() -> None:
                try:
                    # The cancellation may have arrived while opening raw
                    # pipes. Do not send a new exec.run just to cancel it.
                    if cancel_params is not None and cancel is not None and cancel.is_set():
                        raise Cancelled("execution cancelled before dispatch")
                    box_result["result"] = self.call(
                        method,
                        base_params,
                        timeout=timeout,
                        cancel=(cancel if cancel_params is None else None),
                    )
                except BaseException as exc:  # noqa: BLE001 - re-raised on the caller thread
                    box_result["error"] = exc
                finally:
                    done.set()

            worker = threading.Thread(target=invoke, name=f"chrix-call-{method}", daemon=True)
            worker.start()
            while not done.wait(0.05):
                if cancel is not None and not cancelled and cancel.is_set():
                    cancelled = True
                if cancelled and cancel_params is not None and not cancel_done:
                    try:
                        ack = self._cancel_execution(cancel_params, timeout=10.0)
                        cancel_ack = isinstance(ack, dict) and ack.get("cancelled") is True
                        cancel_done = True
                    except NotFoundError:
                        # Concurrent cancellation: the execution may not be registered
                        # yet. Keep retrying while the waiting call is still pending.
                        pass
                    except ChrixError:
                        cancel_done = True
            worker.join()
            error = box_result.get("error")
            result = box_result.get("result")
            failed = error is not None
        finally:
            if not failed:
                # RPC succeeded: let the pumps observe server EOF naturally
                # before we close our ends (the daemon closes the raw pipe as
                # part of completing the operation).
                for thread in threads:
                    thread.join(15.0)
            for stream_id, stream in opened.values():
                try:
                    stream.close()
                except Exception:
                    pass
                if failed and not self.closed:
                    # A reservation opened before a local cancellation or
                    # rejected RPC may still consume a slot on this connection.
                    # Already claimed tickets are one-shot and can be absent.
                    try:
                        self.stream_close(stream_id, timeout=1.0)
                    except ChrixError:
                        pass  # preserve the launch or transport failure
            for thread in threads:
                if thread.is_alive():
                    thread.join(5.0)
                    if thread.is_alive():
                        errors.append(ChrixError("stream pump thread did not finish"))
        cancel_outcome = cancelled and cancel_ack is True and raise_on_cancel
        if error is not None:
            if (
                cancel_outcome
                and isinstance(error, RpcError)
                and (error.code, error.message.strip().lower()) in {
                    (-32005, "cancelled"),
                    (-32603, "execution cancelled before guest launch"),
                }
            ):
                # The peer confirmed withdrawal before launch or explicitly
                # reported cancellation. Never translate transport loss or an
                # unknown guest outcome into successful cancellation.
                raise Cancelled("execution cancelled") from error
            raise error
        if method == "exec.run" and (not isinstance(result, dict) or type(result.get("exit")) is not int):
            # Even a successful exec.cancel is not a substitute for a receipt.
            raise ProtocolError("exec.run result must carry an integer exit status")
        if cancel_outcome:
            raise Cancelled("execution cancelled")
        if errors:
            raise errors[0]
        return result, {param: bytes(box) for param, box in outputs.items()}, cancel_ack

    # -- machine.* --
    def machine_create(
        self,
        name: str,
        *,
        arch: Optional[str] = None,
        cpus: Optional[int] = None,
        ram_mib: Optional[int] = None,
        image: Optional[str] = None,
        live: Optional[bool] = None,
        timeout: Optional[float] = None,
    ) -> dict[str, Any]:
        params = _opt(name=name, arch=arch, cpus=cpus, ramMiB=ram_mib, image=image, live=live)
        return self.call("machine.create", params, timeout=timeout)

    def machine_list(self, *, timeout: Optional[float] = None) -> dict[str, Any]:
        return self.call("machine.list", {}, timeout=timeout)

    def machine_get(self, name: str, *, expected_id: Optional[str] = None, timeout: Optional[float] = None) -> dict[str, Any]:
        return self.call("machine.get", _opt(name=name, expectedId=expected_id), timeout=timeout)

    def machine_configure(
        self,
        name: str,
        *,
        cpus: Optional[int] = None,
        ram_mib: Optional[int] = None,
        live: Optional[bool] = None,
        expected_id: Optional[str] = None,
        timeout: Optional[float] = None,
    ) -> dict[str, Any]:
        params = _opt(name=name, cpus=cpus, ramMiB=ram_mib, live=live, expectedId=expected_id)
        return self.call("machine.configure", params, timeout=timeout)

    def machine_start(self, name: str, *, expected_id: Optional[str] = None, timeout: Optional[float] = None) -> dict[str, Any]:
        return self.call("machine.start", _opt(name=name, expectedId=expected_id), timeout=timeout)

    def machine_stop(self, name: str, *, expected_id: Optional[str] = None, timeout: Optional[float] = None) -> dict[str, Any]:
        return self.call("machine.stop", _opt(name=name, expectedId=expected_id), timeout=timeout)

    def machine_delete(self, name: str, *, expected_id: Optional[str] = None, timeout: Optional[float] = None) -> dict[str, Any]:
        return self.call("machine.delete", _opt(name=name, expectedId=expected_id), timeout=timeout)

    # -- exec.* --
    def exec_run(
        self,
        name: str,
        argv: Any,
        *,
        cwd: Optional[str] = None,
        timeout_ms: Optional[int] = None,
        execution_id: Optional[str] = None,
        stdin: Optional[bytes] = None,
        capture_stdout: bool = False,
        capture_stderr: bool = False,
        on_stdout: Optional[Callable[[bytes], None]] = None,
        on_stderr: Optional[Callable[[bytes], None]] = None,
        task_id: Optional[str] = None,
        expected_id: Optional[str] = None,
        timeout: Optional[float] = None,
        cancel: Optional[threading.Event] = None,
        raise_on_cancel: bool = True,
    ) -> tuple[int, bytes, bytes]:
        """Run an argv vector; returns ``(exit, stdout_bytes, stderr_bytes)``.

        Each output may be captured or delivered as raw chunks to a callback
        on its own reader thread. A streamed output is not buffered and returns
        b''; callbacks should return promptly and may run concurrently.

        When ``cancel`` is acknowledged the execution settles and, by default,
        :class:`Cancelled` is raised; pass ``raise_on_cancel=False`` to receive
        the daemon's exit code instead.
        """
        if isinstance(argv, (str, bytes)) or not isinstance(argv, (list, tuple)):
            raise ValueError("argv must be a sequence of strings")
        argv_list = list(argv)
        if not argv_list:
            raise ValueError("argv must contain at least the program path")
        if cancel is not None and execution_id is None:
            execution_id = _new_execution_id()
        params = _opt(
            name=name,
            argv=argv_list,
            cwd=cwd,
            timeoutMs=timeout_ms,
            executionId=execution_id,
            taskId=task_id,
            expectedId=expected_id,
        )
        streams: dict[str, tuple[str, Optional[bytes]]] = {}
        if stdin is not None:
            streams["stdin"] = ("upload", _as_bytes(stdin))
        sinks = {}
        for param, capture, sink in (("stdout", capture_stdout, on_stdout), ("stderr", capture_stderr, on_stderr)):
            if sink is not None:
                if capture or not callable(sink):
                    raise ValueError(f"provide either capture_{param} or a callable on_{param}")
                sinks[param] = sink
            if capture or sink is not None:
                streams[param] = ("download", None)
        cancel_params = None
        if cancel is not None and execution_id is not None:
            cancel_params = _opt(name=name, executionId=execution_id, expectedId=expected_id)
        result, outputs, _ack = self._call_with_streams(
            "exec.run",
            params,
            streams=streams,
            sinks=sinks,
            timeout=timeout,
            cancel=cancel,
            cancel_params=cancel_params,
            raise_on_cancel=raise_on_cancel,
        )
        return result["exit"], outputs.get("stdout", b""), outputs.get("stderr", b"")

    def exec_cancel(self, name: str, execution_id: str, *, expected_id: Optional[str] = None, timeout: Optional[float] = None) -> dict[str, Any]:
        return self.call("exec.cancel", _opt(name=name, executionId=execution_id, expectedId=expected_id), timeout=timeout)

    def exec_spawn(
        self,
        name: str,
        argv: Any,
        *,
        cwd: Optional[str] = None,
        timeout_ms: Optional[int] = None,
        execution_id: Optional[str] = None,
        task_id: Optional[str] = None,
        expected_id: Optional[str] = None,
        timeout: Optional[float] = None,
    ) -> dict[str, Any]:
        """Start a guest process; attach streams with ``open_stream`` + ``call``."""
        if isinstance(argv, (str, bytes)) or not isinstance(argv, (list, tuple)):
            raise ValueError("argv must be a sequence of strings")
        params = _opt(
            name=name,
            argv=list(argv),
            cwd=cwd,
            timeoutMs=timeout_ms,
            executionId=execution_id,
            taskId=task_id,
            expectedId=expected_id,
        )
        return self.call("exec.spawn", params, timeout=timeout)

    def exec_wait(
        self,
        name: str,
        execution_id: str,
        *,
        timeout_ms: Optional[int] = None,
        expected_id: Optional[str] = None,
        timeout: Optional[float] = None,
    ) -> dict[str, Any]:
        params = _opt(name=name, executionId=execution_id, timeoutMs=timeout_ms, expectedId=expected_id)
        return self.call("exec.wait", params, timeout=timeout)

    def exec_signal(
        self,
        name: str,
        execution_id: str,
        signal: int,
        *,
        expected_id: Optional[str] = None,
        timeout: Optional[float] = None,
    ) -> dict[str, Any]:
        params = _opt(name=name, executionId=execution_id, signal=signal, expectedId=expected_id)
        return self.call("exec.signal", params, timeout=timeout)

    # -- pty.* --
    def pty_open(
        self,
        name: str,
        cols: int,
        rows: int,
        *,
        argv: Optional[Any] = None,
        cwd: Optional[str] = None,
        timeout_ms: Optional[int] = None,
        task_id: Optional[str] = None,
        expected_id: Optional[str] = None,
        timeout: Optional[float] = None,
    ) -> "PtySession":
        if not self._initialized:
            raise NotInitializedError(-32001, "connection is not initialized; call initialize() first")
        if self.closed:
            raise self._closed_error()
        self._check_requirements("pty.open", {"name": name})
        stdin_opened = self.open_stream("upload", timeout=timeout)
        try:
            stdout_opened = self.open_stream("download", timeout=timeout)
        except BaseException:
            stdin_opened.stream.close()
            raise
        params = _opt(
            name=name,
            argv=list(argv) if argv is not None else None,
            cwd=cwd,
            timeoutMs=timeout_ms,
            taskId=task_id,
            cols=cols,
            rows=rows,
            stdin=stdin_opened.stream_id,
            stdout=stdout_opened.stream_id,
            expectedId=expected_id,
        )
        try:
            result = self.call("pty.open", params, timeout=timeout)
            if not isinstance(result, dict) or not isinstance(result.get("ptyId"), str) or not isinstance(result.get("executionId"), str):
                raise ProtocolError("pty.open result must carry ptyId and executionId")
        except BaseException:
            stdin_opened.stream.close()
            stdout_opened.stream.close()
            raise
        return PtySession(
            self,
            name,
            result["ptyId"],
            result["executionId"],
            stdin_opened.stream,
            stdout_opened.stream,
            cols,
            rows,
            expected_id=expected_id,
        )

    def pty_resize(
        self,
        name: str,
        pty_id: str,
        cols: int,
        rows: int,
        *,
        expected_id: Optional[str] = None,
        timeout: Optional[float] = None,
    ) -> dict[str, Any]:
        params = _opt(name=name, ptyId=pty_id, cols=cols, rows=rows, expectedId=expected_id)
        return self.call("pty.resize", params, timeout=timeout)

    def pty_close(
        self,
        name: str,
        pty_id: str,
        *,
        expected_id: Optional[str] = None,
        timeout: Optional[float] = None,
    ) -> dict[str, Any]:
        return self.call("pty.close", _opt(name=name, ptyId=pty_id, expectedId=expected_id), timeout=timeout)

    # -- fs.* --
    def fs_stat(self, name: str, path: str, *, expected_id: Optional[str] = None, timeout: Optional[float] = None) -> dict[str, Any]:
        return self.call("fs.stat", _opt(name=name, path=path, expectedId=expected_id), timeout=timeout)

    def fs_list(
        self,
        name: str,
        path: str,
        *,
        cursor: Optional[str] = None,
        limit: Optional[int] = None,
        expected_id: Optional[str] = None,
        timeout: Optional[float] = None,
    ) -> dict[str, Any]:
        params = _opt(name=name, path=path, cursor=cursor, limit=limit, expectedId=expected_id)
        return self.call("fs.list", params, timeout=timeout)

    def fs_read(
        self,
        name: str,
        path: str,
        *,
        offset_bytes: Optional[int] = None,
        length_bytes: Optional[int] = None,
        expected_id: Optional[str] = None,
        timeout: Optional[float] = None,
    ) -> bytes:
        params = _opt(name=name, path=path, offsetBytes=offset_bytes, lengthBytes=length_bytes, expectedId=expected_id)
        _result, outputs, _ack = self._call_with_streams(
            "fs.read", params, streams={"streamId": ("download", None)}, timeout=timeout
        )
        return outputs.get("streamId", b"")

    def fs_write(
        self,
        name: str,
        path: str,
        data: Any,
        *,
        overwrite: Optional[bool] = None,
        expected_bytes: Optional[int] = None,
        expected_id: Optional[str] = None,
        timeout: Optional[float] = None,
    ) -> dict[str, Any]:
        raw = _as_bytes(data)
        params = _opt(name=name, path=path, overwrite=overwrite, expectedBytes=expected_bytes, expectedId=expected_id)
        result, _outputs, _ack = self._call_with_streams(
            "fs.write", params, streams={"streamId": ("upload", raw)}, timeout=timeout
        )
        return result

    # -- snapshot.* --
    def snapshot_checkpoint(
        self,
        name: str,
        tag: str,
        *,
        kind: Optional[str] = None,
        expected_id: Optional[str] = None,
        timeout: Optional[float] = None,
    ) -> dict[str, Any]:
        params = _opt(name=name, tag=tag, kind=kind, expectedId=expected_id)
        return self.call("snapshot.checkpoint", params, timeout=timeout)

    def snapshot_list(
        self,
        name: str,
        *,
        cursor: Optional[str] = None,
        limit: Optional[int] = None,
        expected_id: Optional[str] = None,
        timeout: Optional[float] = None,
    ) -> dict[str, Any]:
        params = _opt(name=name, cursor=cursor, limit=limit, expectedId=expected_id)
        return self.call("snapshot.list", params, timeout=timeout)

    def snapshot_fork(
        self,
        name: str,
        target: str,
        *,
        tag: Optional[str] = None,
        kind: Optional[str] = None,
        expected_id: Optional[str] = None,
        timeout: Optional[float] = None,
    ) -> dict[str, Any]:
        params = _opt(name=name, target=target, tag=tag, kind=kind, expectedId=expected_id)
        return self.call("snapshot.fork", params, timeout=timeout)

    def snapshot_restore(
        self,
        name: str,
        tag: str,
        target: str,
        *,
        on_port_conflict: Optional[str] = None,
        expected_id: Optional[str] = None,
        timeout: Optional[float] = None,
    ) -> dict[str, Any]:
        params = _opt(name=name, tag=tag, target=target, onPortConflict=on_port_conflict, expectedId=expected_id)
        return self.call("snapshot.restore", params, timeout=timeout)

    def snapshot_drop(self, name: str, tag: str, *, expected_id: Optional[str] = None, timeout: Optional[float] = None) -> dict[str, Any]:
        return self.call("snapshot.drop", _opt(name=name, tag=tag, expectedId=expected_id), timeout=timeout)

    def snapshot_tree(
        self,
        name: Optional[str] = None,
        *,
        cursor: Optional[str] = None,
        limit: Optional[int] = None,
        expected_id: Optional[str] = None,
        timeout: Optional[float] = None,
    ) -> dict[str, Any]:
        params = _opt(name=name, cursor=cursor, limit=limit, expectedId=expected_id)
        return self.call("snapshot.tree", params, timeout=timeout)

    # -- share.* / port.* / permissions.* / workspace projection --
    def share_add(
        self,
        name: str,
        host_path: str,
        path: str,
        *,
        mode: Optional[str] = None,
        expected_id: Optional[str] = None,
        timeout: Optional[float] = None,
    ) -> dict[str, Any]:
        params = _opt(name=name, hostPath=host_path, path=path, mode=mode, expectedId=expected_id)
        return self.call("share.add", params, timeout=timeout)

    def share_list(
        self,
        name: str,
        *,
        cursor: Optional[str] = None,
        limit: Optional[int] = None,
        expected_id: Optional[str] = None,
        timeout: Optional[float] = None,
    ) -> dict[str, Any]:
        return self.call("share.list", _opt(name=name, cursor=cursor, limit=limit, expectedId=expected_id), timeout=timeout)

    def share_remove(self, name: str, share_id: str, *, expected_id: Optional[str] = None, timeout: Optional[float] = None) -> dict[str, Any]:
        return self.call("share.remove", _opt(name=name, shareId=share_id, expectedId=expected_id), timeout=timeout)

    def port_publish(
        self,
        name: str,
        host_port: int,
        guest_port: int,
        *,
        host_ip: Optional[str] = None,
        protocol: Optional[str] = None,
        expected_id: Optional[str] = None,
        timeout: Optional[float] = None,
    ) -> dict[str, Any]:
        params = _opt(
            name=name, hostIp=host_ip, hostPort=host_port, guestPort=guest_port, protocol=protocol, expectedId=expected_id
        )
        return self.call("port.publish", params, timeout=timeout)

    def port_list(
        self,
        name: str,
        *,
        cursor: Optional[str] = None,
        limit: Optional[int] = None,
        expected_id: Optional[str] = None,
        timeout: Optional[float] = None,
    ) -> dict[str, Any]:
        return self.call("port.list", _opt(name=name, cursor=cursor, limit=limit, expectedId=expected_id), timeout=timeout)

    def port_unpublish(self, name: str, port_id: str, *, expected_id: Optional[str] = None, timeout: Optional[float] = None) -> dict[str, Any]:
        return self.call("port.unpublish", _opt(name=name, portId=port_id, expectedId=expected_id), timeout=timeout)

    def permissions_get(self, name: str, *, expected_id: Optional[str] = None, timeout: Optional[float] = None) -> dict[str, Any]:
        return self.call("permissions.get", _opt(name=name, expectedId=expected_id), timeout=timeout)

    def permissions_configure(
        self,
        name: str,
        grants: Any,
        *,
        expected_id: Optional[str] = None,
        timeout: Optional[float] = None,
    ) -> dict[str, Any]:
        return self.call("permissions.configure", _opt(name=name, grants=list(grants), expectedId=expected_id), timeout=timeout)

    def fs_mount(
        self,
        name: str,
        path: str,
        *,
        host_path: Optional[str] = None,
        backend: Optional[str] = None,
        expected_id: Optional[str] = None,
        timeout: Optional[float] = None,
    ) -> dict[str, Any]:
        params = _opt(name=name, path=path, hostPath=host_path, backend=backend, expectedId=expected_id)
        return self.call("fs.mount", params, timeout=timeout)

    def fs_umount(self, name: str, *, expected_id: Optional[str] = None, timeout: Optional[float] = None) -> dict[str, Any]:
        return self.call("fs.umount", _opt(name=name, expectedId=expected_id), timeout=timeout)

    # -- guest.fetch / shm.* / hostCommands.* --
    def guest_fetch(
        self,
        name: str,
        port: int,
        path: str,
        *,
        method: Optional[str] = None,
        timeout_ms: Optional[int] = None,
        body: Optional[bytes] = None,
        expected_id: Optional[str] = None,
        timeout: Optional[float] = None,
    ) -> tuple[dict[str, Any], bytes]:
        params = _opt(name=name, port=int(port), path=path, method=method, timeoutMs=timeout_ms, expectedId=expected_id)
        streams: dict[str, tuple[str, Optional[bytes]]] = {"stdout": ("download", None)}
        if body is not None:
            streams["stdin"] = ("upload", _as_bytes(body))
        result, outputs, _ack = self._call_with_streams("guest.fetch", params, streams=streams, timeout=timeout)
        if not isinstance(result, dict):
            raise ProtocolError("guest.fetch result must be an object")
        return result, outputs.get("stdout", b"")

    def shm_list(self, name: str, *, expected_id: Optional[str] = None, timeout: Optional[float] = None) -> dict[str, Any]:
        return self.call("shm.list", _opt(name=name, expectedId=expected_id), timeout=timeout)

    def shm_create(
        self,
        name: str,
        region: str,
        size_bytes: int,
        *,
        writable: Optional[bool] = None,
        expected_id: Optional[str] = None,
        timeout: Optional[float] = None,
    ) -> dict[str, Any]:
        params = _opt(name=name, region=region, sizeBytes=size_bytes, writable=writable, expectedId=expected_id)
        return self.call("shm.create", params, timeout=timeout)

    def shm_stat(self, name: str, region: str, *, expected_id: Optional[str] = None, timeout: Optional[float] = None) -> dict[str, Any]:
        return self.call("shm.stat", _opt(name=name, region=region, expectedId=expected_id), timeout=timeout)

    def shm_read(
        self,
        name: str,
        region: str,
        offset: int,
        length: int,
        *,
        expected_id: Optional[str] = None,
        timeout: Optional[float] = None,
    ) -> bytes:
        params = _opt(name=name, region=region, offsetBytes=offset, lengthBytes=length, expectedId=expected_id)
        _result, outputs, _ack = self._call_with_streams(
            "shm.read", params, streams={"streamId": ("download", None)}, timeout=timeout
        )
        return outputs.get("streamId", b"")

    def shm_write(
        self,
        name: str,
        region: str,
        offset: int,
        data: Any,
        *,
        expected_id: Optional[str] = None,
        timeout: Optional[float] = None,
    ) -> dict[str, Any]:
        raw = _as_bytes(data)
        params = _opt(name=name, region=region, offsetBytes=offset, lengthBytes=len(raw), expectedId=expected_id)
        result, _outputs, _ack = self._call_with_streams(
            "shm.write", params, streams={"streamId": ("upload", raw)}, timeout=timeout
        )
        return result

    def shm_close(self, name: str, region: str, *, expected_id: Optional[str] = None, timeout: Optional[float] = None) -> dict[str, Any]:
        return self.call("shm.close", _opt(name=name, region=region, expectedId=expected_id), timeout=timeout)

    def host_commands_list(self, name: str, *, expected_id: Optional[str] = None, timeout: Optional[float] = None) -> dict[str, Any]:
        return self.call("hostCommands.list", _opt(name=name, expectedId=expected_id), timeout=timeout)

    def host_commands_poll(
        self,
        name: str,
        grant_ref: str,
        *,
        timeout_ms: Optional[int] = None,
        expected_id: Optional[str] = None,
        timeout: Optional[float] = None,
    ) -> tuple[dict[str, Any], bytes]:
        params = _opt(name=name, grantRef=grant_ref, timeoutMs=timeout_ms, expectedId=expected_id)
        result, outputs, _ack = self._call_with_streams(
            "hostCommands.poll", params, streams={"streamId": ("download", None)}, timeout=timeout
        )
        return result, outputs.get("streamId", b"")

    def host_commands_reply(
        self,
        name: str,
        call_id: str,
        exit_code: int,
        *,
        stdout: Optional[bytes] = None,
        stderr: Optional[bytes] = None,
        expected_id: Optional[str] = None,
        timeout: Optional[float] = None,
    ) -> dict[str, Any]:
        params = _opt(name=name, callId=call_id, exit=exit_code, expectedId=expected_id)
        streams: dict[str, tuple[str, Optional[bytes]]] = {}
        if stdout is not None:
            streams["stdout"] = ("upload", _as_bytes(stdout))
        if stderr is not None:
            streams["stderr"] = ("upload", _as_bytes(stderr))
        if not streams:
            return self.call("hostCommands.reply", params, timeout=timeout)
        result, _outputs, _ack = self._call_with_streams("hostCommands.reply", params, streams=streams, timeout=timeout)
        return result

    # -- session.* --
    def session_open(
        self,
        name: str,
        *,
        persistent_shell: Optional[bool] = None,
        expected_id: Optional[str] = None,
        timeout: Optional[float] = None,
    ) -> dict[str, Any]:
        params = _opt(name=name, persistentShell=persistent_shell, expectedId=expected_id)
        return self.call("session.open", params, timeout=timeout)

    def session_status(
        self,
        name: str,
        session_id: str,
        *,
        expected_id: Optional[str] = None,
        timeout: Optional[float] = None,
    ) -> dict[str, Any]:
        return self.call("session.status", _opt(name=name, sessionId=session_id, expectedId=expected_id), timeout=timeout)

    def session_close(
        self,
        name: str,
        session_id: str,
        *,
        expected_id: Optional[str] = None,
        timeout: Optional[float] = None,
    ) -> dict[str, Any]:
        return self.call("session.close", _opt(name=name, sessionId=session_id, expectedId=expected_id), timeout=timeout)

    # -- cli.invoke / mcp.open --
    def cli_invoke(
        self,
        argv: Any,
        cwd: str = "/",
        *,
        stdin: Optional[bytes] = None,
        timeout: Optional[float] = None,
    ) -> tuple[int, bytes, bytes]:
        if isinstance(argv, (str, bytes)) or not isinstance(argv, (list, tuple)):
            raise ValueError("argv must be a sequence of strings")
        params: dict[str, Any] = {"argv": list(argv), "cwd": cwd}
        streams: dict[str, tuple[str, Optional[bytes]]] = {
            "stdout": ("download", None),
            "stderr": ("download", None),
        }
        if stdin is not None:
            streams["stdin"] = ("upload", _as_bytes(stdin))
        result, outputs, _ack = self._call_with_streams("cli.invoke", params, streams=streams, timeout=timeout)
        exit_code = int(result.get("exit", 0)) if isinstance(result, dict) else 0
        return exit_code, outputs.get("stdout", b""), outputs.get("stderr", b"")

    def mcp_open(
        self,
        name: Optional[str] = None,
        *,
        stdin: Optional[bytes] = None,
        timeout: Optional[float] = None,
    ) -> tuple[int, bytes]:
        params = _opt(name=name)
        streams: dict[str, tuple[str, Optional[bytes]]] = {
            "stdin": ("upload", _as_bytes(stdin) if stdin is not None else b""),
            "stdout": ("download", None),
        }
        result, outputs, _ack = self._call_with_streams("mcp.open", params, streams=streams, timeout=timeout)
        exit_code = int(result.get("exit", 0)) if isinstance(result, dict) else 0
        return exit_code, outputs.get("stdout", b"")

    # -- image.* / docker.* / wayland.* --
    def image_list(
        self,
        *,
        arch: Optional[str] = None,
        cursor: Optional[str] = None,
        limit: Optional[int] = None,
        timeout: Optional[float] = None,
    ) -> dict[str, Any]:
        return self.call("image.list", _opt(arch=arch, cursor=cursor, limit=limit), timeout=timeout)

    def image_get(self, image: str, *, arch: Optional[str] = None, timeout: Optional[float] = None) -> dict[str, Any]:
        return self.call("image.get", _opt(image=image, arch=arch), timeout=timeout)

    def docker_endpoints(self, *, timeout: Optional[float] = None) -> dict[str, Any]:
        return self.call("docker.endpoints", {}, timeout=timeout)

    def docker_containers(
        self,
        mode: str,
        *,
        all_containers: Optional[bool] = None,
        cursor: Optional[str] = None,
        limit: Optional[int] = None,
        timeout: Optional[float] = None,
    ) -> dict[str, Any]:
        params = _opt(mode=mode, all=all_containers, cursor=cursor, limit=limit)
        return self.call("docker.containers", params, timeout=timeout)

    def docker_template_mark_ready(self, container_id: str, *, timeout: Optional[float] = None) -> dict[str, Any]:
        return self.call("docker.template.markReady", {"containerId": container_id}, timeout=timeout)

    def wayland_status(self, name: str, *, expected_id: Optional[str] = None, timeout: Optional[float] = None) -> dict[str, Any]:
        return self.call("wayland.status", _opt(name=name, expectedId=expected_id), timeout=timeout)

    def wayland_configure(
        self,
        name: str,
        enabled: bool,
        *,
        clipboard_text: Optional[bool] = None,
        expected_id: Optional[str] = None,
        timeout: Optional[float] = None,
    ) -> dict[str, Any]:
        params = _opt(name=name, enabled=enabled, clipboardText=clipboard_text, expectedId=expected_id)
        return self.call("wayland.configure", params, timeout=timeout)

    # -- events.* --
    def events_query(
        self,
        *,
        name: Optional[str] = None,
        kinds: Optional[list[str]] = None,
        after: Optional[dict[str, str]] = None,
        limit: Optional[int] = None,
        timeout: Optional[float] = None,
    ) -> dict[str, Any]:
        params = _opt(name=name, kinds=kinds, after=after, limit=limit)
        return self.call("events.query", params, timeout=timeout)

    def events_configure(
        self,
        name: str,
        enabled: bool,
        *,
        write_prefixes: Optional[list[str]] = None,
        retention_seconds: Optional[int] = None,
        expected_id: Optional[str] = None,
        timeout: Optional[float] = None,
    ) -> dict[str, Any]:
        params = _opt(
            name=name,
            enabled=enabled,
            writePrefixes=write_prefixes,
            retentionSeconds=retention_seconds,
            expectedId=expected_id,
        )
        return self.call("events.configure", params, timeout=timeout)

    def subscribe_events(
        self,
        *,
        name: Optional[str] = None,
        kinds: Optional[list[str]] = None,
        after: Optional[dict[str, str]] = None,
        timeout: Optional[float] = None,
    ) -> "EventSubscription":
        """Subscribe to ``events.item`` notifications on this connection."""
        params = _opt(name=name, kinds=kinds, after=after)
        result = self.call("events.subscribe", params, timeout=timeout)
        if not isinstance(result, dict):
            raise ProtocolError("events.subscribe result must be an object")
        sub_id = result.get("subscriptionId")
        head = result.get("head")
        if not isinstance(sub_id, str) or not sub_id or not isinstance(head, dict):
            raise ProtocolError("events.subscribe result must carry subscriptionId and head")
        subscription = EventSubscription(self, sub_id, head)
        with self._sub_lock:
            self._subscriptions[sub_id] = subscription
            orphan = self._orphan_events.pop(sub_id, None)
            if orphan:
                for item in orphan:
                    subscription._push(item)
        return subscription

    # -- metrics / budget / replay --
    def metrics_get(
        self,
        name: str,
        *,
        task_id: Optional[str] = None,
        expected_id: Optional[str] = None,
        timeout: Optional[float] = None,
    ) -> dict[str, Any]:
        return self.call("metrics.get", _opt(name=name, taskId=task_id, expectedId=expected_id), timeout=timeout)

    def budget_set(
        self,
        name: str,
        limits: dict[str, Any],
        action: str,
        *,
        task_id: Optional[str] = None,
        expected_id: Optional[str] = None,
        timeout: Optional[float] = None,
    ) -> dict[str, Any]:
        params = _opt(name=name, taskId=task_id, limits=limits, action=action, expectedId=expected_id)
        return self.call("budget.set", params, timeout=timeout)

    def budget_get(
        self,
        name: str,
        *,
        task_id: Optional[str] = None,
        expected_id: Optional[str] = None,
        timeout: Optional[float] = None,
    ) -> dict[str, Any]:
        return self.call("budget.get", _opt(name=name, taskId=task_id, expectedId=expected_id), timeout=timeout)

    def budget_clear(
        self,
        name: str,
        *,
        task_id: Optional[str] = None,
        expected_id: Optional[str] = None,
        timeout: Optional[float] = None,
    ) -> dict[str, Any]:
        return self.call("budget.clear", _opt(name=name, taskId=task_id, expectedId=expected_id), timeout=timeout)

    def budget_resume(
        self,
        name: str,
        *,
        task_id: Optional[str] = None,
        expected_id: Optional[str] = None,
        timeout: Optional[float] = None,
    ) -> dict[str, Any]:
        return self.call("budget.resume", _opt(name=name, taskId=task_id, expectedId=expected_id), timeout=timeout)

    def replay_record(self, name: str, tag: str, *, expected_id: Optional[str] = None, timeout: Optional[float] = None) -> dict[str, Any]:
        return self.call("replay.record", _opt(name=name, tag=tag, expectedId=expected_id), timeout=timeout)

    def replay_stop(self, name: str, tag: str, *, expected_id: Optional[str] = None, timeout: Optional[float] = None) -> dict[str, Any]:
        return self.call("replay.stop", _opt(name=name, tag=tag, expectedId=expected_id), timeout=timeout)

    def replay_start(
        self,
        name: str,
        tag: str,
        target: str,
        *,
        expected_id: Optional[str] = None,
        timeout: Optional[float] = None,
    ) -> dict[str, Any]:
        return self.call("replay.start", _opt(name=name, tag=tag, target=target, expectedId=expected_id), timeout=timeout)

    def replay_list(
        self,
        name: str,
        *,
        cursor: Optional[str] = None,
        limit: Optional[int] = None,
        expected_id: Optional[str] = None,
        timeout: Optional[float] = None,
    ) -> dict[str, Any]:
        return self.call("replay.list", _opt(name=name, cursor=cursor, limit=limit, expectedId=expected_id), timeout=timeout)

    def replay_drop(self, name: str, tag: str, *, expected_id: Optional[str] = None, timeout: Optional[float] = None) -> dict[str, Any]:
        return self.call("replay.drop", _opt(name=name, tag=tag, expectedId=expected_id), timeout=timeout)

    # -- shutdown --
    def _cancel_execution(self, cancel_params: dict[str, Any], *, timeout: float = 10.0) -> dict[str, Any]:
        """Send ``exec.cancel`` on a secondary control connection.

        The daemon may serialize requests on one control connection (the
        contract fake does), so cancelling a pending ``exec.run`` must not
        share that connection.  ``exec.cancel`` is instance-bound, not
        connection-bound, and the contract tests cancel across connections.
        """
        with self._cancel_lock:
            if self._cancel_client is None or self._cancel_client.closed:
                self._cancel_client = MachineClient.connect(
                    self.pipe_name, timeout=self._default_timeout, connect_timeout=10.0
                )
            cancel_client = self._cancel_client
        try:
            return cancel_client.call("exec.cancel", cancel_params, timeout=timeout)
        except ConnectionClosedError:
            # The daemon may have reaped an idle auxiliary connection; retry once.
            with self._cancel_lock:
                if self._cancel_client is cancel_client:
                    self._cancel_client = None
                try:
                    cancel_client.close()
                except Exception:
                    pass
                fresh = MachineClient.connect(
                    self.pipe_name, timeout=self._default_timeout, connect_timeout=10.0
                )
                self._cancel_client = fresh
            return fresh.call("exec.cancel", cancel_params, timeout=timeout)

    def close(self) -> None:
        with self._lock:
            if self._close_started:
                return
            self._close_started = True
            self._closed = True
        with self._cancel_lock:
            cancel_client = self._cancel_client
            self._cancel_client = None
        if cancel_client is not None and cancel_client is not self:
            try:
                cancel_client.close()
            except Exception:
                pass
        try:
            self._conn.close()
        except Exception:
            pass
        error = ConnectionClosedError("connection closed")
        with self._lock:
            pending = list(self._pending.values())
            self._pending.clear()
            if self._failure is None:
                self._failure = error
        for item in pending:
            item.error = error
            item.event.set()
        with self._sub_lock:
            subs = list(self._subscriptions.values())
            self._subscriptions.clear()
        for sub in subs:
            sub._mark_closed()
        with self._streams_lock:
            streams = list(self._streams)
        for stream in streams:
            try:
                stream.close()
            except Exception:
                pass
        try:
            self._notify_queue.put_nowait(None)
        except Exception:
            pass
        current = threading.current_thread()
        for thread in (self._reader, self._notifier):
            if thread is not None and thread.is_alive() and thread is not current:
                thread.join(2.0)

    def __enter__(self) -> "MachineClient":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()


class PtySession:
    """One open guest pseudo-terminal with its raw stdin/stdout streams."""

    def __init__(
        self,
        client: MachineClient,
        name: str,
        pty_id: str,
        execution_id: str,
        stdin: RawStream,
        stdout: RawStream,
        cols: int,
        rows: int,
        *,
        expected_id: Optional[str] = None,
    ):
        self._client = client
        self.name = name
        self.pty_id = pty_id
        self.execution_id = execution_id
        self.stdin = stdin
        self.stdout = stdout
        self.cols = cols
        self.rows = rows
        self.expected_id = expected_id
        self._closed = False

    @property
    def closed(self) -> bool:
        return self._closed

    def resize(self, cols: int, rows: int, *, timeout: Optional[float] = None) -> dict[str, Any]:
        if self._closed:
            raise ChrixError("pty is closed")
        result = self._client.pty_resize(
            self.name, self.pty_id, cols, rows, expected_id=self.expected_id, timeout=timeout
        )
        self.cols = cols
        self.rows = rows
        return result

    def wait(self, *, timeout_ms: Optional[int] = None, timeout: Optional[float] = None) -> dict[str, Any]:
        return self._client.exec_wait(
            self.name, self.execution_id, timeout_ms=timeout_ms, expected_id=self.expected_id, timeout=timeout
        )

    def signal(self, signum: int, *, timeout: Optional[float] = None) -> dict[str, Any]:
        return self._client.exec_signal(
            self.name, self.execution_id, signum, expected_id=self.expected_id, timeout=timeout
        )

    def cancel(self, *, timeout: Optional[float] = None) -> dict[str, Any]:
        return self._client.exec_cancel(
            self.name, self.execution_id, expected_id=self.expected_id, timeout=timeout
        )

    def close(self, *, timeout: Optional[float] = None) -> Optional[dict[str, Any]]:
        if self._closed:
            return None
        self._closed = True
        try:
            result = self._client.pty_close(self.name, self.pty_id, expected_id=self.expected_id, timeout=timeout)
        finally:
            for stream in (self.stdin, self.stdout):
                try:
                    stream.close()
                except Exception:
                    pass
        return result

    def __enter__(self) -> "PtySession":
        return self

    def __exit__(self, *exc: Any) -> None:
        try:
            self.close()
        except ChrixError:
            pass


class EventSubscription:
    """Ordered ``events.item`` notifications for one subscription id."""

    def __init__(self, client: MachineClient, subscription_id: str, head: dict[str, Any]):
        self._client = client
        self.subscription_id = subscription_id
        self.head = dict(head)
        self._items: deque = deque()
        self._cond = threading.Condition()
        self._closed = False

    @property
    def closed(self) -> bool:
        return self._closed

    def _push(self, item: dict[str, Any]) -> None:
        with self._cond:
            if self._closed:
                return
            self._items.append(item)
            self._cond.notify_all()

    def _mark_closed(self) -> None:
        with self._cond:
            self._closed = True
            self._cond.notify_all()

    def get(self, timeout: Optional[float] = None) -> Optional[dict[str, Any]]:
        """Return the next event item, or None once the subscription is closed."""
        deadline = None if timeout is None else time.monotonic() + timeout
        with self._cond:
            while not self._items and not self._closed:
                if deadline is None:
                    self._cond.wait(0.5)
                else:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise ChrixTimeout(f"no event within {timeout}s")
                    self._cond.wait(min(remaining, 0.5))
            if self._items:
                return self._items.popleft()
            return None

    def __iter__(self):
        while True:
            item = self.get()
            if item is None:
                return
            yield item

    def unsubscribe(self, *, timeout: Optional[float] = None) -> dict[str, Any]:
        """Cancel this subscription on the daemon and close the local queue."""
        if self._closed and self.subscription_id not in self._client._subscriptions:
            return {}
        try:
            result = self._client.call("events.unsubscribe", {"subscriptionId": self.subscription_id}, timeout=timeout)
        except (NotFoundError, ConnectionClosedError):
            result = {}
        finally:
            with self._client._sub_lock:
                self._client._subscriptions.pop(self.subscription_id, None)
                self._client._orphan_events.pop(self.subscription_id, None)
            self._mark_closed()
        return result

    def close(self) -> None:
        try:
            self.unsubscribe()
        except ChrixError:
            self._mark_closed()

    def __enter__(self) -> "EventSubscription":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()


def connect(
    pipe_name: Optional[str] = None,
    *,
    timeout: Optional[float] = 60.0,
    connect_timeout: float = 10.0,
) -> MachineClient:
    """Open a handshaken Machine API client for the local daemon pipe."""
    return MachineClient.connect(pipe_name, timeout=timeout, connect_timeout=connect_timeout)


# ---------------------------------------------------------------------------
# Runtime / Environment compatibility layer (Machine API backed)
# ---------------------------------------------------------------------------

def _legacy_stub(owner: str, name: str, hint: str):
    def method(self, *args: Any, **kwargs: Any) -> Any:
        raise NotSupportedError(f"{owner}.{name} is not part of Machine API v1; {hint}")

    method.__name__ = name
    method.__doc__ = f"Legacy {owner}.{name}; not available through the Machine API v1 SDK."
    return method


class Runtime:
    """High-level façade over the per-user Chrix daemon Machine API.

    The legacy ``bundle`` / ``home`` / ``expected_inventory_sha256`` arguments
    are accepted for source compatibility, but the SDK never starts
    ``chrix.exe`` and never verifies or reads a portable bundle.  The daemon
    owns all machine state.  ``pipe_name`` (or the ``CHRIX_PIPE`` /
    ``CHRIX_HOME`` environment variables) selects the daemon pipe exactly like
    the CLI does.
    """

    def __init__(
        self,
        bundle: Any = None,
        home: Any = None,
        expected_inventory_sha256: Optional[str] = None,
        *,
        verify: bool = True,
        arch: Optional[str] = None,
        pipe_name: Optional[str] = None,
        timeout: Optional[float] = 60.0,
        connect_timeout: float = 10.0,
    ):
        self.bundle = Path(bundle).resolve() if bundle is not None else None
        self.home = Path(home).resolve() if home is not None else None
        self.expected_inventory_sha256 = expected_inventory_sha256
        self.verify = verify  # kept for signature compatibility; no bundle is consulted
        self.arch = arch or "amd64"
        self._explicit_pipe = pipe_name
        self._timeout = timeout
        self._connect_timeout = connect_timeout
        self._client: Optional[MachineClient] = None
        self._client_lock = threading.Lock()
        self._closed = False

    @classmethod
    def discover(
        cls,
        bundle: Any = None,
        home: Any = None,
        expected_inventory_sha256: Optional[str] = None,
        *,
        verify: bool = True,
        arch: Optional[str] = None,
        pipe_name: Optional[str] = None,
        timeout: Optional[float] = 60.0,
        connect_timeout: float = 10.0,
    ) -> "Runtime":
        return cls(
            bundle,
            home,
            expected_inventory_sha256,
            verify=verify,
            arch=arch,
            pipe_name=pipe_name,
            timeout=timeout,
            connect_timeout=connect_timeout,
        )

    @property
    def client(self) -> MachineClient:
        with self._client_lock:
            if self._closed:
                raise ChrixError("runtime is closed")
            if self._client is None:
                self._client = MachineClient.connect(
                    self._explicit_pipe, timeout=self._timeout, connect_timeout=self._connect_timeout
                )
            elif self._client.closed:
                raise ConnectionClosedError("daemon connection is closed; call reconnect()")
            return self._client

    def reconnect(self) -> MachineClient:
        with self._client_lock:
            old = self._client
            self._client = None
        if old is not None:
            try:
                old.close()
            except Exception:
                pass
        return self.client

    def close(self) -> None:
        with self._client_lock:
            self._closed = True
            client = self._client
            self._client = None
        if client is not None:
            try:
                client.close()
            except Exception:
                pass

    def __enter__(self) -> "Runtime":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    # -- Machine API backed operations --
    def create(
        self,
        name: str,
        *,
        distro: str = "default",
        profile: str = "restricted",
        arch: Optional[str] = None,
        ram: Optional[int] = None,
        cpus: Optional[int] = None,
        lightweight: bool = False,
        offline: bool = True,
        cache: Any = None,
        image: Optional[str] = None,
        live: Optional[bool] = None,
    ) -> "Environment":
        """Register a stopped machine and return its handle.

        ``ram`` maps to ``ramMiB``, ``cpus``/``arch``/``image``/``live`` are
        passed through.  ``distro`` (when not ``default``) is used as the image
        only when ``image`` is omitted; the legacy ``profile``, ``lightweight``,
        ``offline`` and ``cache`` options have no Machine API v1 equivalent and
        are accepted for compatibility only.
        """
        chosen_image = image
        if chosen_image is None and distro not in (None, "", "default"):
            chosen_image = distro
        record = self.client.machine_create(
            name, arch=arch, cpus=cpus, ram_mib=ram, image=chosen_image, live=live
        )
        return Environment(self, name, instance_id=record.get("instanceId"), record=record)

    def list_environments(self) -> list[dict[str, Any]]:
        result = self.client.machine_list()
        machines = result.get("machines") if isinstance(result, dict) else None
        return list(machines or [])

    def get_machine(self, name: str) -> dict[str, Any]:
        return self.client.machine_get(name)

    def environment(self, name: str) -> "Environment":
        """Return a handle for an existing machine without contacting the daemon."""
        return Environment(self, name)

    def connect(self, name: str) -> "Environment":
        """Attach to an existing machine; closing the handle does not stop it."""
        record = self.client.machine_get(name)
        env = Environment(self, name, instance_id=record.get("instanceId"), record=record)
        env._attached = True
        return env

    def checkpoint(self, name: str, label: str) -> dict[str, Any]:
        return self.client.snapshot_checkpoint(name, label)

    def list_checkpoints(self, name: str) -> dict[str, Any]:
        return self.client.snapshot_list(name)


class Environment:
    """Handle for one registered machine, bound to its ``instanceId``.

    Instance-bound calls pass ``expectedId`` so a deleted/recreated machine
    with the same name is rejected with ``-32005`` instead of being silently
    replaced.  ``close()`` stops a machine started by this handle; a handle
    obtained through ``Runtime.connect`` never stops the machine on close.
    """

    def __init__(
        self,
        runtime: Runtime,
        name: str,
        *,
        instance_id: Optional[str] = None,
        record: Optional[dict[str, Any]] = None,
        owned: bool = False,
    ):
        self.runtime = runtime
        self.name = name
        self._instance_id = instance_id
        self._record = dict(record) if isinstance(record, dict) else None
        self._started = False
        self._attached = False
        self._owns_runtime = owned
        self.channel = None  # legacy attribute; Machine API v1 has no per-machine MCP channel
        self.broker = None   # legacy attribute; no per-machine broker process is launched
        self.log = None
        self.shm = _ShmClient(self)

    @property
    def client(self) -> MachineClient:
        return self.runtime.client

    @property
    def instance_id(self) -> str:
        if self._instance_id is None:
            record = self.client.machine_get(self.name)
            self._record = record
            self._instance_id = record.get("instanceId")
        if not isinstance(self._instance_id, str) or not self._instance_id:
            raise ProtocolError("machine record is missing instanceId")
        return self._instance_id

    def machine(self, *, timeout: Optional[float] = None) -> dict[str, Any]:
        record = self.client.machine_get(self.name, expected_id=self.instance_id, timeout=timeout)
        self._record = record
        return record

    def configure(
        self,
        *,
        cpus: Optional[int] = None,
        ram_mib: Optional[int] = None,
        live: Optional[bool] = None,
        timeout: Optional[float] = None,
    ) -> dict[str, Any]:
        record = self.client.machine_configure(
            self.name, cpus=cpus, ram_mib=ram_mib, live=live, expected_id=self.instance_id, timeout=timeout
        )
        self._record = record
        return record

    # -- lifecycle --
    def start(
        self,
        log_path: Any = None,
        timeout: float = 330,
        *,
        mode: str = "interp",
        ram: Optional[int] = None,
        cpus: Optional[int] = None,
        safe_mode: bool = False,
        discard_upper: bool = False,
        shm: bool = False,
        host_commands: Any = None,
        cpu_affinity: Any = None,
        priority: Any = None,
        cpu_cap_pct: Any = None,
        large_pages: bool = False,
        net_fast: bool = False,
        admin_opt_in: bool = False,
        shared_aot: Any = None,
    ) -> "Environment":
        """Start this machine (idempotent on the daemon) and return ``self``.

        ``ram``/``cpus`` patch the stopped machine configuration first, like
        the legacy ``chrix start --ram/--cpus`` options.  The legacy broker
        options (``log_path``, ``mode``, ``safe_mode``, ``shm``,
        ``cpu_affinity``, ``priority``, ``cpu_cap_pct``, ``large_pages``,
        ``net_fast``, ``admin_opt_in``, ``shared_aot``) have no Machine API v1
        equivalent and are ignored.  ``host_commands`` callbacks are not
        representable and raise :class:`NotSupportedError`.
        """
        if host_commands:
            raise NotSupportedError(
                "host_commands callbacks are not part of Machine API v1; bind a grant with permissions.configure and use hostCommands.*"
            )
        expected = self.instance_id
        if ram is not None or cpus is not None:
            record = self.client.machine_configure(
                self.name, cpus=cpus, ram_mib=ram, expected_id=expected, timeout=max(30.0, float(timeout) + 10.0)
            )
            self._record = record
        record = self.client.machine_start(
            self.name, expected_id=expected, timeout=max(30.0, float(timeout) + 10.0)
        )
        self._record = record
        if isinstance(record, dict) and isinstance(record.get("instanceId"), str):
            self._instance_id = record["instanceId"]
        self._started = True
        return self

    def stop(self, *, timeout: float = 60.0) -> dict[str, Any]:
        record = self.client.machine_stop(self.name, expected_id=self.instance_id, timeout=timeout)
        self._record = record
        self._started = False
        return record

    def delete(self, *, timeout: float = 60.0) -> dict[str, Any]:
        result = self.client.machine_delete(self.name, expected_id=self.instance_id, timeout=timeout)
        self._started = False
        return result

    def close(self) -> None:
        try:
            if self._started:
                try:
                    self.client.machine_stop(self.name, expected_id=self._instance_id, timeout=120.0)
                except ChrixError:
                    pass
                self._started = False
        finally:
            if self._owns_runtime:
                try:
                    self.runtime.close()
                except Exception:
                    pass

    def __enter__(self) -> "Environment":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    # -- guest execution --
    def _run_argv(
        self,
        argv: list[str],
        *,
        cwd: Optional[str],
        stdin: Optional[bytes],
        timeout: float,
        cancel: Optional[threading.Event],
        capture_stdout: bool = True,
        capture_stderr: bool = False,
    ) -> tuple[int, bytes, bytes]:
        execution_id = _new_execution_id()
        params: dict[str, Any] = {
            "name": self.name,
            "argv": list(argv),
            "executionId": execution_id,
            "timeoutMs": int(timeout * 1000),
            "expectedId": self.instance_id,
        }
        if cwd is not None:
            params["cwd"] = cwd
        streams: dict[str, tuple[str, Optional[bytes]]] = {}
        if stdin is not None:
            streams["stdin"] = ("upload", stdin)
        if capture_stdout:
            streams["stdout"] = ("download", None)
        if capture_stderr:
            streams["stderr"] = ("download", None)
        cancel_params = None
        if cancel is not None:
            cancel_params = {"name": self.name, "executionId": execution_id, "expectedId": self.instance_id}
        result, outputs, _ack = self.client._call_with_streams(
            "exec.run",
            params,
            streams=streams,
            timeout=float(timeout) + 15.0,
            cancel=cancel,
            cancel_params=cancel_params,
            raise_on_cancel=True,
        )
        exit_code = int(result.get("exit", 0)) if isinstance(result, dict) else 0
        return exit_code, outputs.get("stdout", b""), outputs.get("stderr", b"")

    def execute(self, command: str, *, timeout: int = 120, cancel: Optional[threading.Event] = None) -> tuple[int, str]:
        """Run shell text via ``/bin/sh -c``; return ``(exit, stdout_text)``."""
        if not isinstance(command, str):
            raise TypeError("command must be a string")
        if not 0 < timeout <= 120:
            raise ValueError("command timeout must be within 120 s")
        code, stdout, _stderr = self._run_argv(
            ["/bin/sh", "-c", command], cwd=None, stdin=None, timeout=timeout, cancel=cancel, capture_stderr=False
        )
        return code, stdout.decode("utf-8", "replace")

    def run(
        self,
        path: str,
        args: Any = (),
        *,
        cwd: str = "/",
        stdin: bytes = b"",
        timeout: int = 120,
        cancel: Optional[threading.Event] = None,
        abi: str = "native",
    ) -> tuple[int, bytes, bytes]:
        """Run an absolute guest program without a shell; return ``(exit, stdout, stderr)``."""
        if (
            not isinstance(path, str)
            or not path.startswith("/")
            or not isinstance(cwd, str)
            or not cwd.startswith("/")
            or isinstance(args, (str, bytes))
            or type(timeout) is not int
            or not 0 < timeout <= 120
        ):
            raise ValueError("absolute guest paths, argument vector and timeout 1..120 required")
        arg_list = list(args)
        if (
            len(arg_list) > 64
            or any(not isinstance(s, str) or "\0" in s for s in [path, cwd, *arg_list])
            or not isinstance(stdin, bytes)
            or len(stdin) > 49152
        ):
            raise ValueError("invalid argument vector or binary stdin")
        if abi not in ("native", "amd64", "i386"):
            raise ValueError("unknown guest ABI")
        if abi != "native":
            raise NotSupportedError(
                "Machine API v1 exec.run has no abi selector; use session.run with abi for the compat kit"
            )
        code, stdout, stderr = self._run_argv(
            [path, *arg_list],
            cwd=cwd,
            stdin=stdin,
            timeout=timeout,
            cancel=cancel,
            capture_stdout=True,
            capture_stderr=True,
        )
        return code, stdout, stderr

    def create_file(self, path: str, data: bytes) -> None:
        if not isinstance(path, str) or not path.startswith("/") or len(data) > 65536:
            raise ValueError("absolute guest path and at most 64 KiB required")
        self.client.fs_write(
            self.name, path, _as_bytes(data), overwrite=False, expected_id=self.instance_id, timeout=60.0
        )

    def read_file(self, path: str) -> bytes:
        if not isinstance(path, str) or not path.startswith("/"):
            raise ValueError("absolute guest path required")
        return self.client.fs_read(self.name, path, expected_id=self.instance_id, timeout=60.0)

    # -- filesystem helpers --
    def fs_stat(self, path: str, *, timeout: Optional[float] = None) -> dict[str, Any]:
        return self.client.fs_stat(self.name, path, expected_id=self.instance_id, timeout=timeout)

    def fs_list(
        self,
        path: str,
        *,
        cursor: Optional[str] = None,
        limit: Optional[int] = None,
        timeout: Optional[float] = None,
    ) -> dict[str, Any]:
        return self.client.fs_list(
            self.name, path, cursor=cursor, limit=limit, expected_id=self.instance_id, timeout=timeout
        )

    def fs_read(
        self,
        path: str,
        *,
        offset_bytes: Optional[int] = None,
        length_bytes: Optional[int] = None,
        timeout: Optional[float] = None,
    ) -> bytes:
        return self.client.fs_read(
            self.name,
            path,
            offset_bytes=offset_bytes,
            length_bytes=length_bytes,
            expected_id=self.instance_id,
            timeout=timeout,
        )

    def fs_write(
        self,
        path: str,
        data: Any,
        *,
        overwrite: bool = False,
        expected_bytes: Optional[int] = None,
        timeout: Optional[float] = None,
    ) -> dict[str, Any]:
        return self.client.fs_write(
            self.name,
            path,
            data,
            overwrite=overwrite,
            expected_bytes=expected_bytes,
            expected_id=self.instance_id,
            timeout=timeout,
        )

    # -- terminal / sessions --
    def terminal(
        self,
        columns: int = 80,
        rows: int = 24,
        *,
        argv: Optional[Any] = None,
        cwd: Optional[str] = None,
        timeout: Optional[float] = None,
        timeout_ms: Optional[int] = None,
    ) -> "Terminal":
        """Open a fresh guest PTY; closing it does not stop the machine."""
        return Terminal(self, columns, rows, argv=argv, cwd=cwd, timeout=timeout, timeout_ms=timeout_ms)

    def open_session(self, *, persistent_shell: bool = True) -> "ExecSession":
        """Open a connection-bound guest execution session."""
        return ExecSession(self, persistent_shell=persistent_shell)

    # -- HTTP fetch --
    def fetch(
        self,
        port: int,
        path: str = "/",
        *,
        method: str = "GET",
        body: Any = None,
        timeout: int = 15,
        cancel: Optional[threading.Event] = None,
    ) -> dict[str, Any]:
        """Bounded HTTP/1.1 request to the guest's own 127.0.0.1:<port>."""
        method_upper = str(method).upper()
        if method_upper not in ("GET", "HEAD", "POST", "PUT", "DELETE"):
            raise ValueError("unsupported HTTP method")
        if not isinstance(timeout, (int, float)) or not 1 <= timeout <= 30:
            raise ValueError("fetch timeout must be within 1..30 s")
        raw_body = None
        if body is not None:
            raw_body = body.encode("utf-8") if isinstance(body, str) else _as_bytes(body)
            if method_upper not in ("POST", "PUT", "DELETE"):
                raise ValueError("a request body requires POST, PUT or DELETE")
        params: dict[str, Any] = {
            "name": self.name,
            "port": int(port),
            "path": path,
            "method": method_upper,
            "timeoutMs": int(timeout * 1000),
            "expectedId": self.instance_id,
        }
        streams: dict[str, tuple[str, Optional[bytes]]] = {"stdout": ("download", None)}
        if raw_body is not None:
            streams["stdin"] = ("upload", raw_body)
        result, outputs, _ack = self.client._call_with_streams(
            "guest.fetch", params, streams=streams, timeout=float(timeout) + 15.0, cancel=cancel
        )
        if not isinstance(result, dict):
            raise ProtocolError("guest.fetch result must be an object")
        data = outputs.get("stdout", b"")
        return {
            "status": result.get("status"),
            "statusText": result.get("statusText"),
            "headers": dict(result.get("headers") or {}),
            "body": data,
            "text": data.decode("utf-8", "replace"),
        }

    # -- snapshots --
    def snapshot_checkpoint(
        self, tag: str, *, kind: Optional[str] = None, timeout: Optional[float] = None
    ) -> dict[str, Any]:
        return self.client.snapshot_checkpoint(
            self.name, tag, kind=kind, expected_id=self.instance_id, timeout=timeout
        )

    def checkpoint(self, label: str) -> dict[str, Any]:
        return self.snapshot_checkpoint(label)

    def snapshot_list(
        self, *, cursor: Optional[str] = None, limit: Optional[int] = None, timeout: Optional[float] = None
    ) -> dict[str, Any]:
        return self.client.snapshot_list(
            self.name, cursor=cursor, limit=limit, expected_id=self.instance_id, timeout=timeout
        )

    def list_checkpoints(self) -> dict[str, Any]:
        return self.snapshot_list()

    def snapshot_fork(
        self, target: str, *, tag: Optional[str] = None, kind: Optional[str] = None, timeout: Optional[float] = None
    ) -> dict[str, Any]:
        return self.client.snapshot_fork(
            self.name, target, tag=tag, kind=kind, expected_id=self.instance_id, timeout=timeout
        )

    def snapshot_restore(
        self,
        tag: str,
        target: str,
        *,
        on_port_conflict: Optional[str] = None,
        timeout: Optional[float] = None,
    ) -> dict[str, Any]:
        return self.client.snapshot_restore(
            self.name,
            tag,
            target,
            on_port_conflict=on_port_conflict,
            expected_id=self.instance_id,
            timeout=timeout,
        )

    def snapshot_drop(self, tag: str, *, timeout: Optional[float] = None) -> dict[str, Any]:
        return self.client.snapshot_drop(self.name, tag, expected_id=self.instance_id, timeout=timeout)

    def snapshot_tree(
        self, *, cursor: Optional[str] = None, limit: Optional[int] = None, timeout: Optional[float] = None
    ) -> dict[str, Any]:
        return self.client.snapshot_tree(
            self.name, cursor=cursor, limit=limit, expected_id=self.instance_id, timeout=timeout
        )

    def subscribe_events(self, *, kinds: Optional[list[str]] = None, after: Optional[dict[str, str]] = None, timeout: Optional[float] = None) -> EventSubscription:
        return self.client.subscribe_events(name=self.name, kinds=kinds, after=after, timeout=timeout)


class ExecSession:
    """Connection-bound guest execution session over ``session.*``."""

    def __init__(self, env: Environment, *, persistent_shell: bool = True):
        self.env = env
        self.persistent_shell = bool(persistent_shell)
        self.closed = False
        result = env.client.session_open(
            env.name, persistent_shell=self.persistent_shell, expected_id=env.instance_id
        )
        self.session_id = result.get("sessionId")
        self.instance_id = result.get("instanceId")
        if not isinstance(self.session_id, str) or not self.session_id:
            raise ProtocolError("session.open result is missing sessionId")

    def status(self, *, timeout: float = 15, cancel: Optional[threading.Event] = None) -> dict[str, Any]:
        if self.closed:
            raise ChrixError("session is closed")
        return self.env.client.session_status(
            self.env.name, self.session_id, expected_id=self.env.instance_id, timeout=timeout
        )

    def exec(
        self,
        command: str,
        *,
        cwd: Optional[str] = None,
        timeout: int = 60,
        persistent_shell: Optional[bool] = None,
        cancel: Optional[threading.Event] = None,
    ) -> tuple[int, str]:
        if self.closed:
            raise ChrixError("session is closed")
        execution_id = _new_execution_id() if cancel is not None else None
        params: dict[str, Any] = {
            "name": self.env.name,
            "sessionId": self.session_id,
            "command": command,
            "timeoutMs": int(timeout * 1000),
            "expectedId": self.env.instance_id,
        }
        if execution_id is not None:
            params["executionId"] = execution_id
        if cwd is not None:
            params["cwd"] = cwd
        if persistent_shell is not None:
            params["persistentShell"] = bool(persistent_shell)
        cancel_params = None
        if cancel is not None and execution_id is not None:
            cancel_params = {
                "name": self.env.name,
                "executionId": execution_id,
                "expectedId": self.env.instance_id,
            }
        result, outputs, _ack = self.env.client._call_with_streams(
            "session.exec",
            params,
            streams={"stdout": ("download", None)},
            timeout=float(timeout) + 15.0,
            cancel=cancel,
            cancel_params=cancel_params,
            raise_on_cancel=True,
        )
        exit_code = int(result.get("exit", 0)) if isinstance(result, dict) else 0
        return exit_code, outputs.get("stdout", b"").decode("utf-8", "replace")

    def run(
        self,
        path: str,
        args: Any = (),
        *,
        cwd: str = "/",
        stdin: bytes = b"",
        timeout: int = 120,
        abi: str = "native",
        cancel: Optional[threading.Event] = None,
    ) -> tuple[int, bytes, bytes]:
        if self.closed:
            raise ChrixError("session is closed")
        if isinstance(args, (str, bytes)):
            raise ValueError("args must be a sequence of strings")
        execution_id = _new_execution_id() if cancel is not None else None
        params: dict[str, Any] = {
            "name": self.env.name,
            "sessionId": self.session_id,
            "argv": [path, *list(args)],
            "cwd": cwd,
            "timeoutMs": int(timeout * 1000),
            "expectedId": self.env.instance_id,
        }
        if execution_id is not None:
            params["executionId"] = execution_id
        if abi != "native":
            params["abi"] = abi
        streams: dict[str, tuple[str, Optional[bytes]]] = {
            "stdin": ("upload", _as_bytes(stdin)),
            "stdout": ("download", None),
            "stderr": ("download", None),
        }
        cancel_params = None
        if cancel is not None and execution_id is not None:
            cancel_params = {
                "name": self.env.name,
                "executionId": execution_id,
                "expectedId": self.env.instance_id,
            }
        result, outputs, _ack = self.env.client._call_with_streams(
            "session.run",
            params,
            streams=streams,
            timeout=float(timeout) + 15.0,
            cancel=cancel,
            cancel_params=cancel_params,
            raise_on_cancel=True,
        )
        exit_code = int(result.get("exit", 0)) if isinstance(result, dict) else 0
        return exit_code, outputs.get("stdout", b""), outputs.get("stderr", b"")

    def close(self) -> None:
        if self.closed:
            return
        self.closed = True
        try:
            self.env.client.session_close(
                self.env.name, self.session_id, expected_id=self.env.instance_id, timeout=15.0
            )
        except ChrixError:
            pass

    def __enter__(self) -> "ExecSession":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()


class _ShmClient:
    """``env.shm`` compatibility client over ``shm.*`` (broker-mediated regions)."""

    def __init__(self, env: Environment):
        self._env = env

    def _expected(self) -> str:
        return self._env.instance_id

    def list(self) -> dict[str, Any]:
        return self._env.client.shm_list(self._env.name, expected_id=self._expected())

    def create(self, name: str, size: int, *, writable: bool = True) -> dict[str, Any]:
        return self._env.client.shm_create(
            self._env.name, name, size, writable=writable, expected_id=self._expected()
        )

    def stat(self, name: str) -> dict[str, Any]:
        return self._env.client.shm_stat(self._env.name, name, expected_id=self._expected())

    def read(self, name: str, offset: int, length: int) -> bytes:
        return self._env.client.shm_read(self._env.name, name, offset, length, expected_id=self._expected())

    def write(self, name: str, offset: int, data: Any) -> dict[str, Any]:
        raw = data.encode("utf-8") if isinstance(data, str) else _as_bytes(data)
        return self._env.client.shm_write(self._env.name, name, offset, raw, expected_id=self._expected())

    def close(self, name: str) -> dict[str, Any]:
        return self._env.client.shm_close(self._env.name, name, expected_id=self._expected())


class Terminal:
    """Interactive guest PTY with buffered output and an exit-code poll."""

    def __init__(
        self,
        env: Environment,
        columns: int,
        rows: int,
        *,
        argv: Optional[Any] = None,
        cwd: Optional[str] = None,
        timeout: Optional[float] = None,
        timeout_ms: Optional[int] = None,
    ):
        self.env = env
        self._session = env.client.pty_open(
            env.name,
            columns,
            rows,
            argv=argv,
            cwd=cwd,
            timeout_ms=timeout_ms,
            expected_id=env.instance_id,
            timeout=timeout,
        )
        self.pty_id = self._session.pty_id
        self.execution_id = self._session.execution_id
        self.handle = self.pty_id  # legacy attribute
        self._buffer = bytearray()
        self._cond = threading.Condition()
        self._eof = False
        self._exit_code: Optional[int] = None
        self._error: Optional[BaseException] = None
        self._closed = False
        self._reader = threading.Thread(target=self._read_loop, name="chrix-terminal-reader", daemon=True)
        self._reader.start()

    def _read_loop(self) -> None:
        stdout = self._session.stdout
        try:
            while True:
                chunk = stdout.read_some(65536, None)
                if not chunk:
                    break
                with self._cond:
                    self._buffer.extend(chunk)
                    self._cond.notify_all()
        except BaseException as exc:  # noqa: BLE001 - surfaced through exchange()
            if not self._closed:
                with self._cond:
                    self._error = exc
                    self._cond.notify_all()
        finally:
            with self._cond:
                self._eof = True
                self._cond.notify_all()
            code: Optional[int] = None
            if not self._closed:
                try:
                    result = self._session.wait(timeout=15.0)
                    if isinstance(result, dict) and isinstance(result.get("exit"), int):
                        code = result["exit"]
                except NotFoundError:
                    code = None
                except ChrixError as exc:
                    with self._cond:
                        if self._error is None:
                            self._error = exc
                        self._cond.notify_all()
            with self._cond:
                self._exit_code = code
                self._cond.notify_all()

    def exchange(self, data: bytes = b"", *, wait: float = 0.0) -> tuple[int, bytes, Optional[int]]:
        """Write input bytes and return ``(accepted, available_output, exit_code_or_None)``."""
        if self._closed or not self.handle:
            raise ValueError("closed terminal or oversized input")
        if not isinstance(data, bytes) or len(data) > 4096:
            raise ValueError("closed terminal or oversized input")
        if self._error is not None and not self._closed:
            raise ChrixError(f"terminal I/O failed: {self._error}")
        accepted = 0
        if data:
            self._session.stdin.write(data)
            accepted = len(data)
        with self._cond:
            if wait > 0 and not self._buffer and not self._eof:
                self._cond.wait_for(lambda: bool(self._buffer) or self._eof, timeout=wait)
            out = bytes(self._buffer)
            self._buffer.clear()
            return accepted, out, self._exit_code

    def close_stdin(self) -> None:
        """Close the terminal input pipe (client EOF) without closing the PTY."""
        if self._closed:
            return
        try:
            self._session.stdin.close()
        except Exception:
            pass

    def resize(self, columns: int, rows: int) -> dict[str, Any]:
        if self._closed or not self.handle:
            raise ValueError("closed terminal or oversized input")
        return self._session.resize(columns, rows)

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            try:
                self._session.close()
            except ChrixError:
                pass
        finally:
            self.handle = None
            with self._cond:
                self._cond.notify_all()
            if self._reader is not threading.current_thread():
                self._reader.join(3.0)

    def __enter__(self) -> "Terminal":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()


# ---------------------------------------------------------------------------
# legacy entry points that cannot be represented on Machine API v1
# ---------------------------------------------------------------------------

_RUNTIME_LEGACY = {
    "popen": "the SDK no longer launches chrix.exe; connect to the daemon instead",
    "cli": "the SDK no longer launches chrix.exe; use MachineClient.call or the Chrix CLI",
    "host_info": "host topology is not part of Machine API v1",
    "recommend_resources": "resource recommendations are not part of Machine API v1",
    "flow_control": "flow-control bounds are not part of Machine API v1",
    "admin_cache_status": "the admin cache is not part of Machine API v1",
    "kernel_status": "kernel staging is not part of Machine API v1",
    "kernel_stage": "kernel staging is not part of Machine API v1",
    "kernel_swap": "kernel swap is not part of Machine API v1",
    "kernel_commit": "kernel slots are not part of Machine API v1",
    "kernel_rollback": "kernel slots are not part of Machine API v1",
    "kernel_verify": "kernel verification is not part of Machine API v1",
    "kernel_experiment": "kernel experiments are not part of Machine API v1",
    "kernel_diagnostics": "kernel diagnostics are not part of Machine API v1",
    "audit_elf": "audit sandboxes are not part of Machine API v1",
    "audit_image": "audit sandboxes are not part of Machine API v1",
    "save_template": "templates are not part of Machine API v1; use snapshot.checkpoint",
    "list_templates": "templates are not part of Machine API v1; use snapshot.list",
    "fork_template": "templates are not part of Machine API v1; use snapshot.fork",
    "delete_template": "templates are not part of Machine API v1; use snapshot.drop",
    "rollback": "in-place rollback is not part of Machine API v1; use snapshot.restore into a new machine",
    "branch_create": "use snapshot.fork to create a child machine",
    "branch_fanout": "use snapshot.fork to create child machines",
    "branch_list": "use snapshot.tree",
    "branch_promote": "branch promotion is not part of Machine API v1",
    "branch_discard": "use machine.delete on the child machine",
    "branch_prune": "use machine.delete on child machines",
    "range_index": "image range indexing is not part of Machine API v1",
    "range_register": "image range registration is not part of Machine API v1",
    "range_status": "image range status is not part of Machine API v1",
}

_ENVIRONMENT_LEGACY = {
    "call": "the per-machine MCP channel is not part of Machine API v1; use MachineClient methods or MachineClient.call(method, params)",
    "host_capabilities": "host capabilities are not part of Machine API v1; inspect MachineClient.capabilities",
    "revoke": "permission revocation is not part of Machine API v1; use permissions.configure",
    "slot_status": "kernel slots are not part of Machine API v1",
    "slot_commit": "kernel slots are not part of Machine API v1",
    "slot_rollback": "kernel slots are not part of Machine API v1",
    "overlay_status": "overlay status is not part of Machine API v1",
    "rollback": "in-place rollback is not part of Machine API v1; use snapshot_restore into a new machine",
    "branch_create": "use snapshot_fork to create a child machine",
    "branch_fanout": "use snapshot_fork to create child machines",
    "branch_list": "use snapshot_tree",
    "branch_promote": "branch promotion is not part of Machine API v1",
    "branch_discard": "use machine delete on the child machine",
    "branch_prune": "use machine delete on child machines",
    "branch_mcp": "the per-machine MCP channel is not part of Machine API v1; use mcp.open",
}

for _name, _hint in _RUNTIME_LEGACY.items():
    setattr(Runtime, _name, _legacy_stub("Runtime", _name, _hint))
for _name, _hint in _ENVIRONMENT_LEGACY.items():
    setattr(Environment, _name, _legacy_stub("Environment", _name, _hint))
del _name, _hint


def open_vm(
    name: Optional[str] = None,
    *,
    bundle: Any = None,
    home: Any = None,
    expected_inventory_sha256: Optional[str] = None,
    verify: bool = True,
    profile: str = "lightweight",
    arch: Optional[str] = None,
    distro: str = "default",
    ram: Optional[int] = None,
    cpus: Optional[int] = None,
    mode: str = "jit",
    safe_mode: bool = False,
    shm: bool = False,
    host_commands: Any = None,
    log_path: Any = None,
    timeout: int = 180,
    pipe_name: Optional[str] = None,
) -> Environment:
    """Create and start a machine through the daemon in one call.

    Mirrors the legacy one-call helper: returns a started :class:`Environment`
    that owns its :class:`Runtime` connection (closing the handle stops the
    machine and closes the connection).  ``host_commands`` callbacks are not
    representable on Machine API v1 and raise :class:`NotSupportedError`.
    """
    if host_commands:
        raise NotSupportedError(
            "host_commands callbacks are not part of Machine API v1; bind a grant with permissions.configure and use hostCommands.*"
        )
    runtime = Runtime(
        bundle,
        home,
        expected_inventory_sha256,
        verify=verify,
        arch=arch,
        pipe_name=pipe_name,
    )
    vm_name = name or f"vm-{int(time.time() * 1000) % 1000000}"
    try:
        env = runtime.create(
            vm_name,
            distro=distro,
            profile=profile,
            arch=arch,
            ram=ram,
            cpus=cpus,
            lightweight=(profile == "lightweight"),
        )
        env._owns_runtime = True
        env.start(log_path=log_path, timeout=timeout, mode=mode, safe_mode=safe_mode, shm=shm)
        return env
    except BaseException:
        try:
            runtime.close()
        except Exception:
            pass
        raise
