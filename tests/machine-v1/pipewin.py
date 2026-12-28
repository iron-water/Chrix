# SPDX-License-Identifier: GPL-2.0-or-later
"""Zero-dependency Windows named-pipe transport for the Machine API v1 fake
server and its contract tests.

Everything here is ctypes + stdlib; no pip packages are required.

Contract points implemented (see .work/product-v1/board.md):

  * pipe name ``chrix-<SID>`` (or an explicit test-isolated name)
  * CurrentUserOnly-equivalent DACL: owner = current user, protected DACL with
    one ACE granting the current user full control (SDDL
    ``D:P(A;;GA;;;<current user SID>)``), matching .NET
    ``PipeOptions.CurrentUserOnly`` intent (only the current user may open it)
  * byte transmission mode (PIPE_TYPE_BYTE | PIPE_READMODE_BYTE),
    PIPE_REJECT_REMOTE_CLIENTS
  * frame = uint32 LE length + UTF-8 JSON payload, max 262144 bytes
  * overlapped I/O so every read/write can time out instead of hanging tests

The security descriptor is built from SDDL and read back with
GetNamedSecurityInfoW so the tests can assert the ACL instead of trusting it.
"""

from __future__ import annotations

import ctypes
import struct
import sys
import threading
import time
from ctypes import wintypes

if sys.platform != "win32":
    raise ImportError("pipewin.py only runs on Windows")

__all__ = [
    "MAX_FRAME",
    "FrameError",
    "PipeError",
    "PipeTimeout",
    "PipeHandle",
    "PipeServer",
    "connect_pipe",
    "current_user_sid",
    "current_user_sddl",
    "encode_frame",
    "decode_header",
    "send_frame",
    "recv_frame",
    "pipe_security",
    "pipe_info",
    "full_pipe_name",
]

kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)

# --- constants -------------------------------------------------------------

MAX_FRAME = 262144
HEADER = struct.Struct("<I")

PIPE_ACCESS_DUPLEX = 0x00000003
FILE_FLAG_FIRST_PIPE_INSTANCE = 0x00080000
FILE_FLAG_OVERLAPPED = 0x40000000

PIPE_TYPE_BYTE = 0x00000000
PIPE_TYPE_MESSAGE = 0x00000004
PIPE_READMODE_BYTE = 0x00000000
PIPE_READMODE_MESSAGE = 0x00000002
PIPE_WAIT = 0x00000000
PIPE_REJECT_REMOTE_CLIENTS = 0x00000008
PIPE_UNLIMITED_INSTANCES = 255

GENERIC_READ = 0x80000000
GENERIC_WRITE = 0x40000000
OPEN_EXISTING = 3

ERROR_FILE_NOT_FOUND = 2
ERROR_ACCESS_DENIED = 5
ERROR_HANDLE_EOF = 38
ERROR_BROKEN_PIPE = 109
ERROR_PIPE_BUSY = 231
ERROR_NO_DATA = 232
ERROR_PIPE_NOT_CONNECTED = 233
ERROR_OPERATION_ABORTED = 995
ERROR_IO_PENDING = 997
ERROR_PIPE_CONNECTED = 535

WAIT_OBJECT_0 = 0x00000000
WAIT_TIMEOUT = 0x00000102

SE_FILE_OBJECT = 1
OWNER_SECURITY_INFORMATION = 0x00000001
DACL_SECURITY_INFORMATION = 0x00000004
SDDL_REVISION_1 = 1

TOKEN_QUERY = 0x0008
TokenUser = 1

EOF_ERRORS = {ERROR_BROKEN_PIPE, ERROR_PIPE_NOT_CONNECTED, ERROR_NO_DATA, ERROR_HANDLE_EOF}


class PipeError(OSError):
    def __init__(self, winerror: int, message: str = ""):
        super().__init__(winerror, message or f"win32 error {winerror}")
        self.winerror = winerror


class PipeTimeout(TimeoutError):
    pass


class FrameError(Exception):
    """Wire framing violation (bad length prefix, truncated payload, oversize)."""


# --- win32 structures / prototypes ----------------------------------------

class SECURITY_ATTRIBUTES(ctypes.Structure):
    _fields_ = [
        ("nLength", wintypes.DWORD),
        ("lpSecurityDescriptor", ctypes.c_void_p),
        ("bInheritHandle", wintypes.BOOL),
    ]


class OVERLAPPED(ctypes.Structure):
    _fields_ = [
        ("Internal", ctypes.c_size_t),
        ("InternalHigh", ctypes.c_size_t),
        ("Offset", wintypes.DWORD),
        ("OffsetHigh", wintypes.DWORD),
        ("hEvent", wintypes.HANDLE),
    ]


def _proto(dll, name, restype, argtypes):
    fn = getattr(dll, name)
    fn.restype = restype
    fn.argtypes = argtypes
    return fn


CreateNamedPipeW = _proto(
    kernel32,
    "CreateNamedPipeW",
    wintypes.HANDLE,
    [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.POINTER(SECURITY_ATTRIBUTES),
    ],
)
ConnectNamedPipe = _proto(
    kernel32, "ConnectNamedPipe", wintypes.BOOL, [wintypes.HANDLE, ctypes.POINTER(OVERLAPPED)]
)
DisconnectNamedPipe = _proto(kernel32, "DisconnectNamedPipe", wintypes.BOOL, [wintypes.HANDLE])
ReadFile = _proto(
    kernel32,
    "ReadFile",
    wintypes.BOOL,
    [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(OVERLAPPED)],
)
WriteFile = _proto(
    kernel32,
    "WriteFile",
    wintypes.BOOL,
    [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(OVERLAPPED)],
)
FlushFileBuffers = _proto(kernel32, "FlushFileBuffers", wintypes.BOOL, [wintypes.HANDLE])
CloseHandle = _proto(kernel32, "CloseHandle", wintypes.BOOL, [wintypes.HANDLE])
CancelIoEx = _proto(kernel32, "CancelIoEx", wintypes.BOOL, [wintypes.HANDLE, ctypes.POINTER(OVERLAPPED)])
GetOverlappedResult = _proto(
    kernel32,
    "GetOverlappedResult",
    wintypes.BOOL,
    [wintypes.HANDLE, ctypes.POINTER(OVERLAPPED), ctypes.POINTER(wintypes.DWORD), wintypes.BOOL],
)
CreateEventW = _proto(
    kernel32, "CreateEventW", wintypes.HANDLE, [ctypes.c_void_p, wintypes.BOOL, wintypes.BOOL, wintypes.LPCWSTR]
)
ResetEvent = _proto(kernel32, "ResetEvent", wintypes.BOOL, [wintypes.HANDLE])
WaitForSingleObject = _proto(
    kernel32, "WaitForSingleObject", wintypes.DWORD, [wintypes.HANDLE, wintypes.DWORD]
)
CreateFileW = _proto(
    kernel32,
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
WaitNamedPipeW = _proto(kernel32, "WaitNamedPipeW", wintypes.BOOL, [wintypes.LPCWSTR, wintypes.DWORD])
LocalFree = _proto(kernel32, "LocalFree", ctypes.c_void_p, [ctypes.c_void_p])
GetCurrentProcess = _proto(kernel32, "GetCurrentProcess", wintypes.HANDLE, [])
GetNamedPipeInfo = _proto(
    kernel32,
    "GetNamedPipeInfo",
    wintypes.BOOL,
    [
        wintypes.HANDLE,
        ctypes.POINTER(wintypes.DWORD),
        ctypes.POINTER(wintypes.DWORD),
        ctypes.POINTER(wintypes.DWORD),
        ctypes.POINTER(wintypes.DWORD),
    ],
)

ConvertStringSecurityDescriptorToSecurityDescriptorW = _proto(
    advapi32,
    "ConvertStringSecurityDescriptorToSecurityDescriptorW",
    wintypes.BOOL,
    [wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(wintypes.ULONG)],
)
ConvertSecurityDescriptorToStringSecurityDescriptorW = _proto(
    advapi32,
    "ConvertSecurityDescriptorToStringSecurityDescriptorW",
    wintypes.BOOL,
    [ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, ctypes.POINTER(wintypes.LPWSTR), ctypes.POINTER(wintypes.ULONG)],
)
ConvertSidToStringSidW = _proto(
    advapi32, "ConvertSidToStringSidW", wintypes.BOOL, [ctypes.c_void_p, ctypes.POINTER(wintypes.LPWSTR)]
)
OpenProcessToken = _proto(
    advapi32, "OpenProcessToken", wintypes.BOOL, [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
)
GetTokenInformation = _proto(
    advapi32,
    "GetTokenInformation",
    wintypes.BOOL,
    [wintypes.HANDLE, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)],
)
GetNamedSecurityInfoW = _proto(
    advapi32,
    "GetNamedSecurityInfoW",
    wintypes.DWORD,
    [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
    ],
)
GetSecurityInfo = _proto(
    advapi32,
    "GetSecurityInfo",
    wintypes.DWORD,
    [
        wintypes.HANDLE,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
    ],
)


# --- identity / security ---------------------------------------------------

def current_user_sid() -> str:
    """String SID (S-1-5-21-...) of the user running this process."""
    token = wintypes.HANDLE()
    if not OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, ctypes.byref(token)):
        raise PipeError(ctypes.get_last_error(), "OpenProcessToken failed")
    try:
        size = wintypes.DWORD(0)
        GetTokenInformation(token, TokenUser, None, 0, ctypes.byref(size))
        if size.value == 0:
            raise PipeError(ctypes.get_last_error(), "GetTokenInformation(TokenUser) size probe failed")
        buf = ctypes.create_string_buffer(size.value)
        if not GetTokenInformation(token, TokenUser, buf, size.value, ctypes.byref(size)):
            raise PipeError(ctypes.get_last_error(), "GetTokenInformation(TokenUser) failed")
        sid_ptr = ctypes.c_void_p.from_buffer(buf).value  # TOKEN_USER.User.Sid
        text = wintypes.LPWSTR()
        if not ConvertSidToStringSidW(sid_ptr, ctypes.byref(text)):
            raise PipeError(ctypes.get_last_error(), "ConvertSidToStringSidW failed")
        try:
            return str(text.value)
        finally:
            LocalFree(text)
    finally:
        CloseHandle(token)


def current_user_sddl(sid: str | None = None) -> str:
    """Protected DACL with a single ACE: current user gets full control."""
    # Elevated tokens otherwise default the owner to BUILTIN\\Administrators.
    user = sid or current_user_sid()
    return f"O:{user}D:P(A;;GA;;;{user})"


def full_pipe_name(name: str) -> str:
    if name.startswith("\\\\"):
        return name
    return "\\\\?\\pipe\\" + name if name.startswith("?") else "\\\\.\\pipe\\" + name


def _sd_from_sddl(sddl: str) -> ctypes.c_void_p:
    sd = ctypes.c_void_p()
    if not ConvertStringSecurityDescriptorToSecurityDescriptorW(
        sddl, SDDL_REVISION_1, ctypes.byref(sd), None
    ):
        raise PipeError(ctypes.get_last_error(), f"bad SDDL {sddl!r}")
    return sd


def _parse_sddl(sddl: str) -> dict:
    import re

    owner_m = re.search(r"O:(S-[\d-]+)", sddl)
    dacl_m = re.search(r"D:([A-Z]*)((?:\([^)]*\))*)", sddl)
    aces = []
    if dacl_m:
        for ace in re.findall(r"\(([^)]*)\)", dacl_m.group(2)):
            parts = ace.split(";")
            if len(parts) == 6:
                aces.append(
                    {
                        "type": parts[0],
                        "flags": parts[1],
                        "rights": parts[2],
                        "object": parts[3],
                        "trustee": parts[5],
                    }
                )
    return {
        "sddl": sddl,
        "owner": owner_m.group(1) if owner_m else None,
        "daclProtected": bool(dacl_m and "P" in dacl_m.group(1)),
        "aces": aces,
    }


def handle_security(handle: int) -> dict:
    """Read back owner + DACL of a connected pipe handle (evidence, not trust)."""
    owner = ctypes.c_void_p()
    group = ctypes.c_void_p()
    dacl = ctypes.c_void_p()
    sacl = ctypes.c_void_p()
    sd = ctypes.c_void_p()
    err = GetSecurityInfo(
        handle,
        SE_FILE_OBJECT,
        OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
        ctypes.byref(owner),
        ctypes.byref(group),
        ctypes.byref(dacl),
        ctypes.byref(sacl),
        ctypes.byref(sd),
    )
    if err != 0:
        raise PipeError(err, "GetSecurityInfo failed")
    try:
        text = wintypes.LPWSTR()
        if not ConvertSecurityDescriptorToStringSecurityDescriptorW(
            sd, SDDL_REVISION_1, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, ctypes.byref(text), None
        ):
            raise PipeError(ctypes.get_last_error(), "ConvertSecurityDescriptorToStringSecurityDescriptorW failed")
        try:
            sddl = str(text.value)
        finally:
            LocalFree(text)
    finally:
        LocalFree(sd)
    return _parse_sddl(sddl)


def pipe_security(target) -> dict:
    """Security descriptor of a pipe: accepts a connected handle or a pipe name.

    With a name a temporary client connection is opened (the current user must
    be allowed to connect for the probe itself to work).
    """
    if isinstance(target, PipeHandle):
        return handle_security(target.handle)
    if isinstance(target, int):
        return handle_security(target)
    probe = connect_pipe(str(target), 5.0)
    try:
        return handle_security(probe.handle)
    finally:
        probe.close()


def pipe_info(handle: int) -> dict:
    """GetNamedPipeInfo flags of a connected handle (byte mode proof)."""
    flags = wintypes.DWORD()
    out_buf = wintypes.DWORD()
    in_buf = wintypes.DWORD()
    max_inst = wintypes.DWORD()
    if not GetNamedPipeInfo(
        handle, ctypes.byref(flags), ctypes.byref(out_buf), ctypes.byref(in_buf), ctypes.byref(max_inst)
    ):
        raise PipeError(ctypes.get_last_error(), "GetNamedPipeInfo failed")
    return {
        "flags": flags.value,
        "byteMode": (flags.value & (PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE)) == 0,
        "outBuffer": out_buf.value,
        "inBuffer": in_buf.value,
        "maxInstances": max_inst.value,
    }


# --- overlapped pipe handle ------------------------------------------------

class PipeHandle:
    """Duplex byte-mode pipe handle with overlapped read/write + timeouts."""

    def __init__(self, handle: int, *, name: str = ""):
        self.handle = int(handle)
        self.name = name
        self._ev = CreateEventW(None, True, False, None)
        if not self._ev:
            err = ctypes.get_last_error()
            CloseHandle(self.handle)
            raise PipeError(err, "CreateEventW failed")
        self._closed = False
        self._io_lock = threading.Lock()

    # -- raw overlapped op --
    def _overlapped(self, issue, timeout):
        ov = OVERLAPPED()
        ov.hEvent = self._ev
        ResetEvent(self._ev)
        transferred = wintypes.DWORD(0)
        ok = issue(ctypes.byref(ov), ctypes.byref(transferred))
        if ok:
            return True, transferred.value, 0
        err = ctypes.get_last_error()
        if err != ERROR_IO_PENDING:
            return False, 0, err
        wait_ms = 0xFFFFFFFF if timeout is None else max(0, int(timeout * 1000))
        w = WaitForSingleObject(self._ev, wait_ms)
        if w == WAIT_OBJECT_0:
            if GetOverlappedResult(self.handle, ctypes.byref(ov), ctypes.byref(transferred), False):
                return True, transferred.value, 0
            return False, 0, ctypes.get_last_error()
        if w == WAIT_TIMEOUT:
            CancelIoEx(self.handle, ctypes.byref(ov))
            # Wait for the kernel to release the OVERLAPPED before we drop it.
            if GetOverlappedResult(self.handle, ctypes.byref(ov), ctypes.byref(transferred), True):
                return True, transferred.value, 0
            return False, 0, WAIT_TIMEOUT
        return False, 0, ctypes.get_last_error()

    def read_some(self, max_bytes: int, timeout: float | None = None) -> bytes:
        """Read 1..max_bytes; returns b'' on EOF. Raises PipeTimeout on timeout."""
        if self._closed:
            raise PipeError(ERROR_PIPE_NOT_CONNECTED, "pipe handle closed")
        if max_bytes <= 0:
            return b""
        buf = ctypes.create_string_buffer(max_bytes)

        def issue(ov, count):
            return ReadFile(self.handle, ctypes.cast(buf, ctypes.c_void_p), max_bytes, count, ov)

        with self._io_lock:
            ok, n, err = self._overlapped(issue, timeout)
        if ok:
            return buf.raw[:n]
        if err in EOF_ERRORS:
            return b""
        if err == WAIT_TIMEOUT:
            raise PipeTimeout(f"read timed out after {timeout}s")
        if err == ERROR_OPERATION_ABORTED:
            return b""
        raise PipeError(err, "ReadFile failed")

    def read_exact(self, n: int, timeout: float | None = None) -> bytes:
        deadline = None if timeout is None else time.monotonic() + timeout
        out = bytearray()
        while len(out) < n:
            remain = None if deadline is None else max(0.0, deadline - time.monotonic())
            if remain is not None and remain <= 0:
                raise PipeTimeout(f"read_exact({n}) timed out, got {len(out)}")
            chunk = self.read_some(n - len(out), remain)
            if not chunk:
                raise EOFError(f"EOF after {len(out)} of {n} bytes")
            out += chunk
        return bytes(out)

    def write_all(self, data: bytes, timeout: float | None = None) -> None:
        if self._closed:
            raise PipeError(ERROR_PIPE_NOT_CONNECTED, "pipe handle closed")
        view = memoryview(data)
        deadline = None if timeout is None else time.monotonic() + timeout
        while view:
            chunk = bytes(view)
            buf = ctypes.create_string_buffer(chunk, len(chunk))

            def issue(ov, count, _buf=buf, _len=len(chunk)):
                return WriteFile(self.handle, ctypes.cast(_buf, ctypes.c_void_p), _len, count, ov)

            remain = None if deadline is None else max(0.0, deadline - time.monotonic())
            if remain is not None and remain <= 0:
                raise PipeTimeout(f"write_all({len(data)}) timed out")
            with self._io_lock:
                ok, n, err = self._overlapped(issue, remain)
            if not ok:
                if err == WAIT_TIMEOUT:
                    raise PipeTimeout(f"write timed out after {timeout}s")
                if err in EOF_ERRORS:
                    raise PipeError(err, "peer closed pipe")
                raise PipeError(err, "WriteFile failed")
            if n == 0:
                raise PipeError(ERROR_NO_DATA, "WriteFile wrote 0 bytes")
            view = view[n:]

    def flush(self, timeout: float | None = None) -> None:
        """Wait until the peer has consumed everything written (server side)."""
        FlushFileBuffers(self.handle)

    def info(self) -> dict:
        return pipe_info(self.handle)

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            CancelIoEx(self.handle, None)
        except Exception:
            pass
        CloseHandle(self.handle)
        CloseHandle(self._ev)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False


# --- server ----------------------------------------------------------------

class PipeServer:
    """Named-pipe listener: byte mode, CurrentUserOnly-equivalent DACL.

    Instances are created on demand by accept(); one accept() call waits for
    one client connection. The server keeps no hidden threads: the caller
    decides how many accept loops it runs (the fake server runs one per pipe).
    """

    def __init__(
        self,
        name: str,
        *,
        sddl: str | None = None,
        max_instances: int = PIPE_UNLIMITED_INSTANCES,
        in_buffer: int = 65536,
        out_buffer: int = 65536,
    ):
        self.name = name
        self.full_name = full_pipe_name(name)
        self.sddl = sddl or current_user_sddl()
        self.max_instances = max_instances
        self.in_buffer = in_buffer
        self.out_buffer = out_buffer
        self._sd = _sd_from_sddl(self.sddl)
        self._sa = SECURITY_ATTRIBUTES(
            ctypes.sizeof(SECURITY_ATTRIBUTES), ctypes.cast(self._sd, ctypes.c_void_p), False
        )
        self._first = True
        self._closed = False
        self._lock = threading.Lock()
        self._pending_handle: int | None = None
        self._pending_ev: int | None = None

    def _create_instance(self) -> int:
        open_mode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED
        if self._first:
            open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE
        pipe_mode = PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS
        h = CreateNamedPipeW(
            self.full_name,
            open_mode,
            pipe_mode,
            self.max_instances,
            self.out_buffer,
            self.in_buffer,
            0,
            ctypes.byref(self._sa),
        )
        if not h or h == ctypes.c_void_p(-1).value:
            err = ctypes.get_last_error()
            raise PipeError(err, f"CreateNamedPipeW({self.full_name}) failed (win32 {err})")
        self._first = False
        return int(h)

    def accept(self, timeout: float | None = None) -> PipeHandle | None:
        """Wait for one client. Returns None on timeout or when closed."""
        if self._closed:
            return None
        h = self._create_instance()
        ev = CreateEventW(None, True, False, None)
        if not ev:
            err = ctypes.get_last_error()
            CloseHandle(h)
            raise PipeError(err, "CreateEventW failed")
        handed_off = False
        try:
            with self._lock:
                if self._closed:
                    return None
                self._pending_handle = h
                self._pending_ev = ev
            ov = OVERLAPPED()
            ov.hEvent = ev
            ResetEvent(ev)
            ok = ConnectNamedPipe(h, ctypes.byref(ov))
            if ok:
                handed_off = True
                return PipeHandle(h, name=self.name)
            err = ctypes.get_last_error()
            if err in (ERROR_PIPE_CONNECTED, ERROR_NO_DATA):
                # client connected (and possibly closed) before ConnectNamedPipe
                handed_off = True
                return PipeHandle(h, name=self.name)
            if err == ERROR_IO_PENDING:
                wait_ms = 0xFFFFFFFF if timeout is None else max(0, int(timeout * 1000))
                w = WaitForSingleObject(ev, wait_ms)
                if w == WAIT_OBJECT_0:
                    transferred = wintypes.DWORD(0)
                    if GetOverlappedResult(h, ctypes.byref(ov), ctypes.byref(transferred), False):
                        handed_off = True
                        return PipeHandle(h, name=self.name)
                    err2 = ctypes.get_last_error()
                    if err2 in (ERROR_PIPE_CONNECTED, ERROR_NO_DATA):
                        handed_off = True
                        return PipeHandle(h, name=self.name)
                    if err2 == ERROR_OPERATION_ABORTED:
                        return None
                    raise PipeError(err2, "ConnectNamedPipe completion failed")
                if w == WAIT_TIMEOUT:
                    CancelIoEx(h, ctypes.byref(ov))
                    transferred = wintypes.DWORD(0)
                    GetOverlappedResult(h, ctypes.byref(ov), ctypes.byref(transferred), True)
                    return None
                raise PipeError(ctypes.get_last_error(), "WaitForSingleObject failed")
            if err == ERROR_OPERATION_ABORTED:
                return None
            raise PipeError(err, f"ConnectNamedPipe failed (win32 {err})")
        finally:
            with self._lock:
                if self._pending_handle == h:
                    self._pending_handle = None
                    self._pending_ev = None
            CloseHandle(ev)
            if not handed_off:
                # A timed-out/cancelled instance must be closed: left open it
                # would still accept client connections that nobody serves.
                CloseHandle(h)

    def close(self) -> None:
        with self._lock:
            self._closed = True
            h = self._pending_handle
            if h:
                try:
                    CancelIoEx(h, None)
                except Exception:
                    pass
        try:
            LocalFree(self._sd)
        except Exception:
            pass


def connect_pipe(name: str, timeout: float = 5.0) -> PipeHandle:
    """Client connect with retry (waiting for a listening instance)."""
    full = full_pipe_name(name)
    deadline = time.monotonic() + timeout
    last_err = 0
    while True:
        h = CreateFileW(
            full,
            GENERIC_READ | GENERIC_WRITE,
            0,
            None,
            OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED,
            None,
        )
        if h and h != ctypes.c_void_p(-1).value:
            return PipeHandle(int(h), name=name)
        last_err = ctypes.get_last_error()
        if last_err not in (ERROR_FILE_NOT_FOUND, ERROR_PIPE_BUSY):
            raise PipeError(last_err, f"CreateFileW({full}) failed (win32 {last_err})")
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise PipeTimeout(f"connect {full} timed out after {timeout}s (win32 {last_err})")
        if last_err == ERROR_PIPE_BUSY:
            WaitNamedPipeW(full, max(1, int(min(remaining, 0.2) * 1000)))
        else:
            time.sleep(min(remaining, 0.02))


# --- framing ---------------------------------------------------------------

def encode_frame(payload: bytes) -> bytes:
    if len(payload) > MAX_FRAME:
        raise FrameError(f"frame payload {len(payload)} exceeds {MAX_FRAME}")
    return HEADER.pack(len(payload)) + payload


def decode_header(header: bytes) -> int:
    if len(header) != 4:
        raise FrameError("header must be 4 bytes")
    return HEADER.unpack(header)[0]


def send_frame(pipe: PipeHandle, payload: bytes, timeout: float | None = None) -> None:
    pipe.write_all(encode_frame(payload), timeout=timeout)


class FrameReader:
    """Incremental frame parser: feed arbitrary chunks, pop complete payloads.

    Unlike recv_frame(), a read timeout between chunks never loses partially
    received data, so servers can poll for shutdown while a slow client is
    still streaming one large frame.
    """

    def __init__(self, max_frame: int = MAX_FRAME, min_frame: int = 1):
        self.max_frame = max_frame
        self.min_frame = min_frame
        self.buf = bytearray()

    def feed(self, chunk: bytes) -> None:
        self.buf += chunk

    def pop(self):
        """Return the next complete payload (bytes), or None if incomplete.

        Raises FrameError when the length prefix is outside [min_frame, max_frame].
        """
        if len(self.buf) < 4:
            return None
        (n,) = HEADER.unpack_from(self.buf, 0)
        if n < self.min_frame:
            raise FrameError(f"frame length {n} is below minFrameBytes {self.min_frame}")
        if n > self.max_frame:
            raise FrameError(f"frame length {n} exceeds max {self.max_frame}")
        if len(self.buf) < 4 + n:
            return None
        payload = bytes(self.buf[4 : 4 + n])
        del self.buf[: 4 + n]
        return payload

    def pending(self) -> int:
        return len(self.buf)


def recv_frame(pipe: PipeHandle, timeout: float | None = None) -> bytes | None:
    """Read one frame. Returns None on clean EOF at a frame boundary."""
    head = bytearray()
    deadline = None if timeout is None else time.monotonic() + timeout
    while len(head) < 4:
        remain = None if deadline is None else max(0.0, deadline - time.monotonic())
        if remain is not None and remain <= 0:
            raise PipeTimeout("frame header timed out")
        chunk = pipe.read_some(4 - len(head), remain)
        if not chunk:
            if not head:
                return None
            raise FrameError(f"truncated frame header ({len(head)} of 4 bytes)")
        head += chunk
    (n,) = HEADER.unpack(bytes(head))
    if n > MAX_FRAME:
        raise FrameError(f"frame length {n} exceeds max {MAX_FRAME}")
    data = bytearray()
    while len(data) < n:
        remain = None if deadline is None else max(0.0, deadline - time.monotonic())
        if remain is not None and remain <= 0:
            raise PipeTimeout("frame payload timed out")
        chunk = pipe.read_some(n - len(data), remain)
        if not chunk:
            raise FrameError(f"truncated frame payload ({len(data)} of {n} bytes)")
        data += chunk
    return bytes(data)
