# SPDX-License-Identifier: GPL-2.0-or-later
"""Automated F0.4 end-to-end verification for `tools/chrix-terminal.ps1` and Fufucode FUI.

Verifies:
  1. Fail-closed validation in `tools/chrix-terminal.ps1`:
     - Rejects full filesystem/drive roots (`C:\\`) in `-ShareRw` / `-ShareRo`.
     - Rejects wildcard (`0.0.0.0`) / broadcast (`255.255.255.255`) / bare forwards, and blocks
       non-loopback IPv4 forwards unless `-AllowNonLoopbackForward` is explicitly set.
     - Rejects `-Offline` combined with `-Forward` / `-Proxy` / `-UseHostProxy`.
     - Rejects persisting secret-looking `-Env` keys (`OPENAI_API_KEY=...`) into Windows Terminal
       `settings.json` via `-InstallProfile` (enforcing `-PassEnv`).
     - Validates `-PrintPlan` defaults (4 vCPU, 1024 MiB, jit, durable disk-cache, detach-key=none,
       --net-fast), explicit `-AdminOptIn`, loopback proxy rewriting to `host.chrix.internal`,
       and strict `-PassEnv` allowlist without leaking unlisted host variables.
  2. Windows Terminal `-InstallProfile` preservation (on a temporary copy of `settings.json`):
     - Preserves unrelated profiles and user customizations (`tabColor`, `opacity`, `bellStyle`,
       `useAcrylic`, `icon`) when updating the existing `"Chrix"` profile in place.
     - Adds a separate `"Chrix · FUI"` profile cleanly without touching `"Chrix"`, and confirms
       the emitted `pwsh -File` commandline parses cleanly with `-PrintPlan`.
  3. Real Windows ConPTY (`CreatePseudoConsole`) launch via `tools/chrix-terminal.ps1`:
     - Mounts explicit `--share-rw` workspace at `/mnt/<drive>`, reads host seed file, writes
       guest output file verified on host.
     - Passes allowlisted `-PassEnv`, explicit `-Env`, non-secret `WT_SESSION`, and rewritten
       `-Proxy` (`127.0.0.1` -> `host.chrix.internal`) via RAM-only `/run/chrix-session/next.sh`
       (verified unlinked immediately after sourcing, zero host secret leakage).
     - Reaches local host model gateway (`http://host.chrix.internal:<port>/v1/chat/completions`)
       with Bearer token + SSE stream (bypassing proxy via `NO_PROXY`) AND reaches outbound URL
       via host HTTP proxy.
     - Verifies explicit controlled `-Forward 127.0.0.1:<port>=<guestPort>` inbound TCP roundtrip.
     - Exits cleanly and returns environment state to `stopped`.
  4. Optional real Fufucode FUI end-to-end acceptance (`--fui-env` / `--fui-dir`):
     - Runs real Linux `.NET 11` `fui` inside `mio@NaiLoong` via `tools/chrix-terminal.ps1` under
       real Windows ConPTY: verifies startup, alt-screen + 24-bit rendering, keyboard input
       (composer typing + `/doctor` + `F1` help + `Ctrl+P` palette + `Esc`), SGR mouse click/wheel,
       `ResizePseudoConsole` (`SIGWINCH`), clean `Ctrl+D` exit, and VM `stopped`.
"""
import argparse
import ctypes
from ctypes import wintypes
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time


ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / 'tools' / 'chrix-terminal.ps1'

# ---- Win32 ConPTY helpers (stdlib ctypes only) ----
kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)

PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE = 0x00020016
EXTENDED_STARTUPINFO_PRESENT = 0x00080000
STARTF_USESTDHANDLES = 0x00000100
CREATE_UNICODE_ENVIRONMENT = 0x00000400
WAIT_OBJECT_0 = 0x00000000


class COORD(ctypes.Structure):
    _fields_ = [('X', ctypes.c_short), ('Y', ctypes.c_short)]


class SECURITY_ATTRIBUTES(ctypes.Structure):
    _fields_ = [
        ('nLength', wintypes.DWORD),
        ('lpSecurityDescriptor', wintypes.LPVOID),
        ('bInheritHandle', wintypes.BOOL),
    ]


class STARTUPINFOW(ctypes.Structure):
    _fields_ = [
        ('cb', wintypes.DWORD),
        ('lpReserved', wintypes.LPWSTR),
        ('lpDesktop', wintypes.LPWSTR),
        ('lpTitle', wintypes.LPWSTR),
        ('dwX', wintypes.DWORD),
        ('dwY', wintypes.DWORD),
        ('dwXSize', wintypes.DWORD),
        ('dwYSize', wintypes.DWORD),
        ('dwXCountChars', wintypes.DWORD),
        ('dwYCountChars', wintypes.DWORD),
        ('dwFillAttribute', wintypes.DWORD),
        ('dwFlags', wintypes.DWORD),
        ('wShowWindow', wintypes.WORD),
        ('cbReserved2', wintypes.WORD),
        ('lpReserved2', ctypes.c_void_p),
        ('hStdInput', wintypes.HANDLE),
        ('hStdOutput', wintypes.HANDLE),
        ('hStdError', wintypes.HANDLE),
    ]


class STARTUPINFOEXW(ctypes.Structure):
    _fields_ = [
        ('StartupInfo', STARTUPINFOW),
        ('lpAttributeList', ctypes.c_void_p),
    ]


class PROCESS_INFORMATION(ctypes.Structure):
    _fields_ = [
        ('hProcess', wintypes.HANDLE),
        ('hThread', wintypes.HANDLE),
        ('dwProcessId', wintypes.DWORD),
        ('dwThreadId', wintypes.DWORD),
    ]


kernel32.CreatePipe.argtypes = [
    ctypes.POINTER(wintypes.HANDLE), ctypes.POINTER(wintypes.HANDLE),
    ctypes.POINTER(SECURITY_ATTRIBUTES), wintypes.DWORD,
]
kernel32.CreatePipe.restype = wintypes.BOOL
kernel32.CreatePseudoConsole.argtypes = [
    COORD, wintypes.HANDLE, wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE),
]
kernel32.CreatePseudoConsole.restype = ctypes.c_long
kernel32.ResizePseudoConsole.argtypes = [wintypes.HANDLE, COORD]
kernel32.ResizePseudoConsole.restype = ctypes.c_long
kernel32.ClosePseudoConsole.argtypes = [wintypes.HANDLE]
kernel32.ClosePseudoConsole.restype = None
kernel32.InitializeProcThreadAttributeList.argtypes = [
    ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, ctypes.POINTER(ctypes.c_size_t),
]
kernel32.InitializeProcThreadAttributeList.restype = wintypes.BOOL
kernel32.UpdateProcThreadAttribute.argtypes = [
    ctypes.c_void_p, wintypes.DWORD, ctypes.c_size_t, ctypes.c_void_p,
    ctypes.c_size_t, ctypes.c_void_p, ctypes.c_void_p,
]
kernel32.UpdateProcThreadAttribute.restype = wintypes.BOOL
kernel32.DeleteProcThreadAttributeList.argtypes = [ctypes.c_void_p]
kernel32.DeleteProcThreadAttributeList.restype = None
kernel32.CreateProcessW.argtypes = [
    wintypes.LPCWSTR, wintypes.LPWSTR, ctypes.c_void_p, ctypes.c_void_p,
    wintypes.BOOL, wintypes.DWORD, ctypes.c_void_p, wintypes.LPCWSTR,
    ctypes.c_void_p, ctypes.POINTER(PROCESS_INFORMATION),
]
kernel32.CreateProcessW.restype = wintypes.BOOL
kernel32.ReadFile.argtypes = [
    wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD,
    ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p,
]
kernel32.ReadFile.restype = wintypes.BOOL
kernel32.WriteFile.argtypes = [
    wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD,
    ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p,
]
kernel32.WriteFile.restype = wintypes.BOOL
kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
kernel32.WaitForSingleObject.restype = wintypes.DWORD
kernel32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
kernel32.GetExitCodeProcess.restype = wintypes.BOOL
kernel32.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
kernel32.TerminateProcess.restype = wintypes.BOOL
kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
kernel32.CloseHandle.restype = wintypes.BOOL


def build_env_block(env: dict[str, str]) -> ctypes.Array:
    items = sorted(env.items(), key=lambda kv: kv[0].upper())
    raw = ''.join(f'{k}={v}\0' for k, v in items) + '\0'
    return ctypes.create_unicode_buffer(raw)


class ConPtySession:
    def __init__(self, cmdline: str, cwd: str, env: dict[str, str], cols: int = 120, rows: int = 34):
        self.cmdline = cmdline
        self.hpc = wintypes.HANDLE()
        self.in_write = wintypes.HANDLE()
        self.out_read = wintypes.HANDLE()
        self.pi = PROCESS_INFORMATION()
        self._buf = bytearray()
        self._lock = threading.Lock()
        self._closed = False
        self._attr_buf = None

        in_read = wintypes.HANDLE()
        out_write = wintypes.HANDLE()
        sa = SECURITY_ATTRIBUTES(ctypes.sizeof(SECURITY_ATTRIBUTES), None, False)
        if not kernel32.CreatePipe(ctypes.byref(in_read), ctypes.byref(self.in_write), ctypes.byref(sa), 0):
            raise OSError(ctypes.get_last_error(), 'CreatePipe(in)')
        if not kernel32.CreatePipe(ctypes.byref(self.out_read), ctypes.byref(out_write), ctypes.byref(sa), 262144):
            raise OSError(ctypes.get_last_error(), 'CreatePipe(out)')

        hr = kernel32.CreatePseudoConsole(COORD(cols, rows), in_read, out_write, 0, ctypes.byref(self.hpc))
        kernel32.CloseHandle(in_read)
        kernel32.CloseHandle(out_write)
        if hr != 0:
            raise OSError(f'CreatePseudoConsole failed hr=0x{hr & 0xffffffff:08x}')

        size = ctypes.c_size_t(0)
        kernel32.InitializeProcThreadAttributeList(None, 1, 0, ctypes.byref(size))
        self._attr_buf = ctypes.create_string_buffer(size.value)
        if not kernel32.InitializeProcThreadAttributeList(self._attr_buf, 1, 0, ctypes.byref(size)):
            raise OSError(ctypes.get_last_error(), 'InitializeProcThreadAttributeList')
        if not kernel32.UpdateProcThreadAttribute(
            self._attr_buf, 0, PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE,
            ctypes.c_void_p(self.hpc.value), ctypes.sizeof(wintypes.HANDLE), None, None,
        ):
            raise OSError(ctypes.get_last_error(), 'UpdateProcThreadAttribute')

        si = STARTUPINFOEXW()
        si.StartupInfo.cb = ctypes.sizeof(STARTUPINFOEXW)
        si.StartupInfo.dwFlags = STARTF_USESTDHANDLES
        si.lpAttributeList = ctypes.cast(self._attr_buf, ctypes.c_void_p)
        cmd_buf = ctypes.create_unicode_buffer(cmdline)
        env_buf = build_env_block(env)
        ok = kernel32.CreateProcessW(
            None, cmd_buf, None, None, False,
            EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT,
            ctypes.byref(env_buf), cwd, ctypes.byref(si), ctypes.byref(self.pi),
        )
        if not ok:
            err = ctypes.get_last_error()
            kernel32.DeleteProcThreadAttributeList(self._attr_buf)
            kernel32.ClosePseudoConsole(self.hpc)
            raise OSError(err, f'CreateProcessW failed for {cmdline}')

        self._reader = threading.Thread(target=self._read_loop, daemon=True)
        self._reader.start()

    def _read_loop(self) -> None:
        buf = ctypes.create_string_buffer(16384)
        got = wintypes.DWORD(0)
        while True:
            ok = kernel32.ReadFile(self.out_read, buf, len(buf), ctypes.byref(got), None)
            if not ok or got.value == 0:
                break
            with self._lock:
                self._buf.extend(buf.raw[:got.value])

    def write(self, data: bytes) -> None:
        off = 0
        written = wintypes.DWORD(0)
        while off < len(data):
            chunk = data[off:]
            ok = kernel32.WriteFile(self.in_write, chunk, len(chunk), ctypes.byref(written), None)
            if not ok:
                raise OSError(ctypes.get_last_error(), 'WriteFile(ConPTY)')
            off += written.value

    def resize(self, cols: int, rows: int) -> None:
        hr = kernel32.ResizePseudoConsole(self.hpc, COORD(cols, rows))
        if hr != 0:
            raise OSError(f'ResizePseudoConsole failed hr=0x{hr & 0xffffffff:08x}')

    def output_bytes(self) -> bytes:
        with self._lock:
            return bytes(self._buf)

    def output_text(self) -> str:
        return self.output_bytes().decode('utf-8', errors='replace')

    def wait_for(self, needle: bytes, timeout: float = 30.0, start_offset: int = 0) -> int:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            with self._lock:
                idx = self._buf.find(needle, start_offset)
                if idx >= 0:
                    return idx
            if self.poll() is not None:
                with self._lock:
                    return self._buf.find(needle, start_offset)
            time.sleep(0.05)
        return -1

    def poll(self) -> int | None:
        r = kernel32.WaitForSingleObject(self.pi.hProcess, 0)
        if r == WAIT_OBJECT_0:
            code = wintypes.DWORD(0)
            kernel32.GetExitCodeProcess(self.pi.hProcess, ctypes.byref(code))
            return int(code.value)
        return None

    def wait(self, timeout: float = 30.0) -> int:
        ms = int(timeout * 1000)
        r = kernel32.WaitForSingleObject(self.pi.hProcess, ms)
        if r != WAIT_OBJECT_0:
            raise TimeoutError(f'ConPTY child timed out after {timeout}s')
        code = wintypes.DWORD(0)
        kernel32.GetExitCodeProcess(self.pi.hProcess, ctypes.byref(code))
        return int(code.value)

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        if self.poll() is None:
            kernel32.TerminateProcess(self.pi.hProcess, 1)
            kernel32.WaitForSingleObject(self.pi.hProcess, 3000)
        kernel32.ClosePseudoConsole(self.hpc)
        kernel32.CloseHandle(self.in_write)
        kernel32.CloseHandle(self.out_read)
        kernel32.CloseHandle(self.pi.hThread)
        kernel32.CloseHandle(self.pi.hProcess)
        if self._attr_buf is not None:
            kernel32.DeleteProcThreadAttributeList(self._attr_buf)
        self._reader.join(timeout=2.0)


def free_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


def start_mock_gateway(expected_key: str):
    hits: list[dict] = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            pass

        def do_GET(self):
            hits.append({'method': 'GET', 'path': self.path, 'auth': self.headers.get('Authorization', '')})
            if self.path.rstrip('/') == '/v1/models':
                body = json.dumps({
                    'object': 'list',
                    'data': [{'id': 'f04-mock-model', 'object': 'model', 'owned_by': 'chrix-f04'}],
                }).encode('utf-8')
                self.send_response(200)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            else:
                self.send_response(404)
                self.end_headers()

        def do_POST(self):
            length = int(self.headers.get('Content-Length', '0'))
            raw = self.rfile.read(length) if length > 0 else b''
            auth = self.headers.get('Authorization', '')
            hits.append({'method': 'POST', 'path': self.path, 'auth': auth, 'bytes': len(raw)})
            if expected_key and auth != f'Bearer {expected_key}':
                self.send_response(401)
                self.end_headers()
                self.wfile.write(b'unauthorized')
                return
            if self.path == '/v1/chat/completions':
                self.send_response(200)
                self.send_header('Content-Type', 'text/event-stream')
                self.send_header('Cache-Control', 'no-cache')
                self.end_headers()
                for chunk in [
                    'data: {"id":"chatcmpl-f04","object":"chat.completion.chunk","created":1765800000,"model":"f04-mock-model","choices":[{"index":0,"delta":{"role":"assistant","content":"hello-f04-chrix-live"},"finish_reason":null}]}\n\n',
                    'data: {"id":"chatcmpl-f04","object":"chat.completion.chunk","created":1765800000,"model":"f04-mock-model","choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}\n\n',
                    'data: [DONE]\n\n',
                ]:
                    self.wfile.write(chunk.encode('utf-8'))
                    self.wfile.flush()
                    time.sleep(0.02)
            else:
                self.send_response(404)
                self.end_headers()

    srv = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, srv.server_address[1], hits


def start_mock_proxy():
    proxied: list[str] = []

    class ProxyHandler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            pass

        def do_GET(self):
            proxied.append(self.path)
            body = f'PROXIED-OK:{self.path}'.encode('utf-8')
            self.send_response(200)
            self.send_header('Content-Type', 'text/plain')
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = ThreadingHTTPServer(('127.0.0.1', 0), ProxyHandler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, srv.server_address[1], proxied


def run_pwsh(args: list[str], env: dict[str, str] | None = None, timeout: int = 30) -> subprocess.CompletedProcess:
    pwsh = shutil.which('pwsh') or 'pwsh.exe'
    full_env = os.environ.copy()
    if env:
        full_env.update(env)
    return subprocess.run(
        [pwsh, '-NoLogo', '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', str(SCRIPT), *args],
        cwd=str(ROOT), env=full_env, capture_output=True, text=True, timeout=timeout,
    )


def strip_ansi(s: str) -> str:
    s = re.sub(r'\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)', '', s)
    s = re.sub(r'\x1b\[[0-?]*[ -/]*[@-~]', '', s)
    s = re.sub(r'\x1b[@-Z\\-_]', '', s)
    return s


def test_security_guards_and_plan(rt: Path, assets: Path, work_dir: Path) -> dict:
    results = {}
    ws = work_dir / 'ws-plan'
    ws.mkdir(parents=True, exist_ok=True)
    fake_localappdata = work_dir / 'localappdata-plan'
    (fake_localappdata / 'FuFuCode').mkdir(parents=True, exist_ok=True)
    (fake_localappdata / 'FuFuCode' / 'chrix-magpie-sync.json').write_text(json.dumps({
        'schemaVersion': 1,
        'endpoint': {
            'providerName': 'Magpie',
            'baseUrl': 'http://127.0.0.1:3425/v1',
            'apiKeyEnvironmentVariable': 'MAGPIE_API_KEY',
            'models': ['magpie/test-a', 'magpie/test-b'],
            'api': 'openai-completions',
        },
        'thinkingLevel': 'high',
    }), encoding='utf-8')
    fake_fui_linux = work_dir / 'fui-linux-plan'
    fui_ver_dir = fake_fui_linux / 'versions' / '2.4.99-test1234'
    fui_ver_dir.mkdir(parents=True, exist_ok=True)
    (fake_fui_linux / 'current.txt').write_text('2.4.99-test1234', encoding='utf-8')
    for fname in ('fui', 'fui.dll', 'FumoHost', 'FumoHost.dll'):
        (fui_ver_dir / fname).write_bytes(b'stub')
    base_env = {
        'CHRIX_HOME': str(work_dir / 'home-plan'),
        'CHRIX_RUNTIME': str(rt / 'worker'),
        'CHRIX_ASSETS': str(assets),
        'LOCALAPPDATA': str(fake_localappdata),
        'CHRIX_FUI_LINUX_ROOT': str(fake_fui_linux),
        'F04_PASS_TOKEN': 'tok-allow-123',
        'F04_UNLISTED_HOST': 'should-never-leak',
        'WT_SESSION': 'wt-plan-session-uuid',
    }
    Path(base_env['CHRIX_HOME']).mkdir(parents=True, exist_ok=True)

    # 1. Reject full drive root share
    r = run_pwsh(['-Runtime', str(rt), '-Assets', str(assets), '-ShareRw', 'C:\\', '-PrintPlan'], base_env)
    assert r.returncode != 0 and 'filesystem root' in (r.stderr + r.stdout).lower(), f'expected drive root rejection: {r.returncode} {r.stdout} {r.stderr}'
    r2 = run_pwsh(['-Runtime', str(rt), '-Assets', str(assets), '-ShareRo', 'C:\\', '-PrintPlan'], base_env)
    assert r2.returncode != 0 and 'filesystem root' in (r2.stderr + r2.stdout).lower(), f'expected ro drive root rejection: {r2.returncode}'
    results['reject_drive_root'] = True

    # 2. Reject wildcard 0.0.0.0, broadcast, bare forward, and non-loopback without opt-in
    for bad_fw in ['0.0.0.0:8080=8080', '255.255.255.255:8080=8080', ':8080=8080', '*:8080=8080', '192.0.2.10:8080=8080']:
        rf = run_pwsh(['-Runtime', str(rt), '-Assets', str(assets), '-Forward', bad_fw, '-PrintPlan'], base_env)
        assert rf.returncode != 0, f'expected forward rejection for {bad_fw}, got rc=0 stdout={rf.stdout}'
    # Even with -AllowNonLoopbackForward, 0.0.0.0 is STILL rejected!
    rf_wild = run_pwsh(['-Runtime', str(rt), '-Assets', str(assets), '-Forward', '0.0.0.0:8080=8080', '-AllowNonLoopbackForward', '-PrintPlan'], base_env)
    assert rf_wild.returncode != 0, 'wildcard 0.0.0.0 must be rejected even with -AllowNonLoopbackForward'
    # Concrete non-loopback IPv4 is accepted ONLY with explicit -AllowNonLoopbackForward
    rf_lan = run_pwsh(['-Runtime', str(rt), '-Assets', str(assets), '-Forward', '192.0.2.10:18080=8080', '-AllowNonLoopbackForward', '-PrintPlan'], base_env)
    assert rf_lan.returncode == 0, f'explicit concrete non-loopback failed: {rf_lan.stderr}'
    results['reject_wildcard_and_unopted_nonloopback'] = True

    # 3. Reject contradictory -Offline + -Forward / -Proxy
    ro1 = run_pwsh(['-Runtime', str(rt), '-Assets', str(assets), '-Offline', '-Forward', '127.0.0.1:18080=8080', '-PrintPlan'], base_env)
    ro2 = run_pwsh(['-Runtime', str(rt), '-Assets', str(assets), '-Offline', '-Proxy', 'http://127.0.0.1:2081', '-PrintPlan'], base_env)
    assert ro1.returncode != 0 and ro2.returncode != 0, 'offline contradictions must be rejected'
    results['reject_offline_contradictions'] = True

    # 4a. Validate default non-elevated -PrintPlan (no --admin-opt-in unless elevated or opted in)
    rp_def = run_pwsh(['-EnvName', 'plan-default', '-Runtime', str(rt), '-Assets', str(assets), '-PrintPlan'], base_env)
    assert rp_def.returncode == 0, f'default -PrintPlan failed: {rp_def.stderr}'
    plan_def = json.loads(rp_def.stdout)
    assert plan_def['cpus'] == 4 and plan_def['ramMiB'] == 1024 and plan_def['diskCache'] == 'durable' and plan_def['detachKey'] == 'none', plan_def
    assert plan_def['adminOptIn'] == plan_def['isElevated'], plan_def
    assert ('--admin-opt-in' in plan_def['startArgs']) == plan_def['isElevated'], plan_def

    # 4b. Validate -PrintPlan with explicit F0.4 grants, proxy loopback rewrite, -AdminOptIn, and strict -PassEnv allowlist
    rp = run_pwsh([
        '-EnvName', 'plan-env', '-Runtime', str(rt), '-Assets', str(assets),
        '-ShareRw', str(ws),
        '-Forward', '127.0.0.1:18080=8080,127.0.0.1:18081=8081',
        '-PassEnv', 'F04_PASS_TOKEN',
        '-Env', 'FUI_GRAPHICS=sixel;;FUI_THEME=dark',
        '-Proxy', 'http://127.0.0.1:2081',
        '-AdminOptIn', '-PrintPlan',
    ], base_env)
    assert rp.returncode == 0, f'-PrintPlan failed: {rp.stderr}\n{rp.stdout}'
    plan = json.loads(rp.stdout)
    assert plan['cpus'] == 4 and plan['ramMiB'] == 1024 and plan['mode'] == 'jit', plan
    assert plan['diskCache'] == 'durable' and plan['detachKey'] == 'none', plan
    assert plan['adminOptIn'] is True and '--admin-opt-in' in plan['startArgs'], plan
    assert '--net-fast' in plan['startArgs'] and '--disk-cache' in plan['startArgs'], plan
    assert plan['guestWorkspace'].startswith('/mnt/'), plan
    assert plan['forwards'] == ['127.0.0.1:18080=8080', '127.0.0.1:18081=8081'], plan
    assert plan['proxy'] == 'http://host.chrix.internal:2081', plan
    assert 'host.chrix.internal' in plan['noProxy'], plan
    keys = set(plan['sessionEnvKeys'])
    assert {'WT_SESSION', 'TERM_PROGRAM', 'CHRIX_GUEST', 'CHRIX_WORKSPACE', 'CHRIX_SHARE_MODE', 'HTTP_PROXY', 'HTTPS_PROXY', 'NO_PROXY', 'F04_PASS_TOKEN', 'FUI_GRAPHICS', 'FUI_THEME'}.issubset(keys), keys
    assert 'F04_UNLISTED_HOST' not in keys, f'unlisted host var leaked: {keys}'
    assert plan['magpieSync']['enabled'] is True and plan['magpieSync']['connected'] is True, plan['magpieSync']
    assert plan['magpieSync']['baseUrl'] == 'http://host.chrix.internal:3425/v1', plan['magpieSync']
    assert plan['magpieSync']['source'].endswith('chrix-magpie-sync.json'), plan['magpieSync']
    assert plan['fuiSync']['enabled'] is True and plan['fuiSync']['versionId'] == '2.4.99-test1234', plan['fuiSync']
    rp_nomagpie = run_pwsh(['-EnvName', 'plan-env', '-Runtime', str(rt), '-Assets', str(assets), '-NoMagpieSync', '-NoFuiSync', '-PrintPlan'], base_env)
    assert rp_nomagpie.returncode == 0, rp_nomagpie.stderr
    plan_nomagpie = json.loads(rp_nomagpie.stdout)
    assert plan_nomagpie['magpieSync']['enabled'] is False, plan_nomagpie['magpieSync']
    assert plan_nomagpie['fuiSync']['enabled'] is False, plan_nomagpie['fuiSync']
    results['print_plan'] = plan

    # 5. -InstallProfile preserves existing settings.json + rejects secret -Env
    tmp_settings = work_dir / 'wt-settings.json'
    seed = {
        'defaultProfile': '{61c54bbd-c2c6-5271-96e7-009a87ff44bf}',
        'profiles': {
            'list': [
                {'guid': '{61c54bbd-c2c6-5271-96e7-009a87ff44bf}', 'name': 'PowerShell', 'commandline': 'pwsh.exe'},
                {
                    'guid': '{9d6c2c48-26a4-4f8b-9f1a-3b5c7d9e0f12}',
                    'name': 'Chrix',
                    'commandline': 'pwsh.exe -File old.ps1',
                    'icon': str(ROOT / 'tools' / 'chrix-icon.png'),
                    'tabColor': '#E74856',
                    'opacity': 80,
                    'bellStyle': ['audible', 'window', 'taskbar'],
                    'useAcrylic': False,
                    'font': {'face': 'JetBrainsMono NFM', 'size': 14},
                },
            ]
        },
    }
    tmp_settings.write_text(json.dumps(seed, indent=2), encoding='utf-8')

    # Secret -Env refused in -InstallProfile
    r_sec = run_pwsh([
        '-InstallProfile', '-SettingsPath', str(tmp_settings),
        '-Env', 'OPENAI_API_KEY=sk-must-not-write',
    ], base_env)
    assert r_sec.returncode != 0 and 'PassEnv' in (r_sec.stderr + r_sec.stdout), f'secret env should be refused in settings.json: {r_sec.stderr}'

    # Update default Chrix profile in place: must preserve custom fields & create .bak
    r_upd = run_pwsh(['-InstallProfile', '-SettingsPath', str(tmp_settings)], base_env)
    assert r_upd.returncode == 0, f'-InstallProfile update failed: {r_upd.stderr}'
    assert Path(str(tmp_settings) + '.bak').exists(), 'missing settings.json.bak'
    after1 = json.loads(tmp_settings.read_text(encoding='utf-8'))
    plist1 = after1['profiles']['list']
    assert len(plist1) == 2 and plist1[0]['name'] == 'PowerShell', plist1
    chrix_p = plist1[1]
    assert chrix_p['tabColor'] == '#E74856' and chrix_p['opacity'] == 80 and chrix_p['useAcrylic'] is False, chrix_p
    assert chrix_p['bellStyle'] == ['audible', 'window', 'taskbar'], chrix_p
    assert chrix_p['icon'].endswith('chrix-icon.png'), chrix_p

    # Add separate FUI profile without touching default Chrix profile
    fui_guid = '{11111111-2222-3333-4444-555555555555}'
    r_fui = run_pwsh([
        '-InstallProfile', '-SettingsPath', str(tmp_settings),
        '-ProfileName', 'Chrix · FUI', '-ProfileGuid', fui_guid,
        '-EnvName', 'f04-fui', '-Runtime', str(rt), '-Assets', str(assets),
        '-ShareRw', str(ws), '-Forward', '127.0.0.1:18080=8080',
        '-PassEnv', 'F04_PASS_TOKEN,MAGPIE_API_KEY',
        '-Env', 'FUI_GRAPHICS=sixel;;FUI_THEME=dark',
        '-Proxy', 'http://127.0.0.1:2081',
        '-Command', 'fui',
    ], base_env)
    assert r_fui.returncode == 0, f'-InstallProfile FUI failed: {r_fui.stderr}'
    after2 = json.loads(tmp_settings.read_text(encoding='utf-8'))
    assert len(after2['profiles']['list']) == 3
    assert after2['profiles']['list'][1]['guid'] == '{9d6c2c48-26a4-4f8b-9f1a-3b5c7d9e0f12}'
    fui_p = after2['profiles']['list'][2]
    assert fui_p['guid'] == fui_guid and fui_p['icon'].endswith('chrix-icon.png'), fui_p

    # Execute the generated Windows Terminal commandline directly with -PrintPlan appended!
    r_cmd = subprocess.run(
        fui_p['commandline'] + ' -PrintPlan',
        cwd=str(ROOT), env={**os.environ, **base_env},
        capture_output=True, text=True, timeout=30,
    )
    assert r_cmd.returncode == 0, f'generated WT commandline failed: {r_cmd.stderr}\nCMD={fui_p["commandline"]}'
    gen_plan = json.loads(r_cmd.stdout)
    assert gen_plan['envName'] == 'f04-fui' and gen_plan['share'] == str(ws.resolve()), gen_plan
    assert gen_plan['forwards'] == ['127.0.0.1:18080=8080'] and gen_plan['command'] == 'fui', gen_plan
    assert gen_plan['proxy'] == 'http://host.chrix.internal:2081', gen_plan
    results['install_profile_preserved_and_executable'] = True
    return results


def test_conpty_thin_launch(rt: Path, assets: Path, work_dir: Path) -> dict:
    home_dir = work_dir / 'home-smoke'
    ws_dir = work_dir / 'ws-smoke'
    if home_dir.exists():
        shutil.rmtree(home_dir)
    if ws_dir.exists():
        shutil.rmtree(ws_dir)
    home_dir.mkdir(parents=True)
    ws_dir.mkdir(parents=True)

    seed_text = 'host-workspace-seed-f04-2026'
    (ws_dir / 'host-seed.txt').write_text(seed_text, encoding='utf-8')

    api_key = 'sk-f04-live-token-9876'
    gw_srv, gw_port, gw_hits = start_mock_gateway(api_key)
    px_srv, px_port, px_hits = start_mock_proxy()
    fwd_host_port = free_tcp_port()
    fwd_guest_port = 18765

    guest_probe = r"""
import json, os, socket, stat, sys, urllib.request

checks = {}
checks['user'] = os.environ.get('USER', '')
checks['host'] = socket.gethostname()
checks['cwd'] = os.getcwd()
checks['chrix_guest'] = os.environ.get('CHRIX_GUEST', '')
checks['ws_env'] = os.environ.get('CHRIX_WORKSPACE', '')
checks['share_mode'] = os.environ.get('CHRIX_SHARE_MODE', '')
checks['wt_session'] = os.environ.get('WT_SESSION', '')
checks['term_program'] = os.environ.get('TERM_PROGRAM', '')
checks['term'] = os.environ.get('TERM', '')
checks['colorterm'] = os.environ.get('COLORTERM', '')
checks['api_key_ok'] = (os.environ.get('F04_TEST_API_KEY') == 'sk-f04-live-token-9876')
checks['unlisted_absent'] = ('F04_UNLISTED_SECRET' not in os.environ)
checks['fui_graphics'] = os.environ.get('FUI_GRAPHICS', '')
checks['http_proxy'] = os.environ.get('HTTP_PROXY', '')
checks['no_proxy'] = os.environ.get('NO_PROXY', '')
checks['next_sh_unlinked'] = (not os.path.exists('/run/chrix-session/next.sh'))

# 0. Verify Magpie sync merged into guest ~/.local/share/FuFuCode/settings.json (0600) and cleaned up temp staging
fufu_settings_path = os.path.expanduser('~/.local/share/FuFuCode/settings.json')
st_fufu = os.stat(fufu_settings_path)
fufu_cfg = json.loads(open(fufu_settings_path, 'r', encoding='utf-8').read())
checks['magpie_mode_0600'] = (stat.S_IMODE(st_fufu.st_mode) == 0o600)
checks['magpie_provider'] = (fufu_cfg.get('endpoint') or {}).get('providerName', '')
checks['magpie_base_url'] = (fufu_cfg.get('endpoint') or {}).get('baseUrl', '')
checks['magpie_models'] = (fufu_cfg.get('endpoint') or {}).get('models', [])
checks['magpie_thinking'] = fufu_cfg.get('thinkingLevel', '')
checks['magpie_stage_cleaned'] = (not any(n.startswith('magpie-') for n in os.listdir('/run/chrix-session')))
# Simulate user picking a model inside guest FUI; next launch re-sync must preserve it!
fufu_cfg['selectedModel'] = 'guest-picked-model'
fufu_cfg['endpoint']['modelId'] = 'guest-picked-model'
open(fufu_settings_path, 'w', encoding='utf-8').write(json.dumps(fufu_cfg, indent=2) + '\n')

# 1. Workspace 9P read/write check
seed = open(os.path.join(checks['ws_env'], 'host-seed.txt'), 'r', encoding='utf-8').read().strip()
checks['seed_ok'] = (seed == 'host-workspace-seed-f04-2026')
open(os.path.join(checks['ws_env'], 'guest-wrote.txt'), 'w', encoding='utf-8').write('guest-f04-rw-verified')

# 2. Local host Model Gateway via host.chrix.internal (bypassing proxy via NO_PROXY)
gw_url = os.environ['F04_GATEWAY'] + '/chat/completions'
req = urllib.request.Request(
    gw_url, data=b'{"model":"f04-mock-model","stream":true}',
    headers={'Authorization': 'Bearer ' + os.environ['F04_TEST_API_KEY'], 'Content-Type': 'application/json'},
    method='POST',
)
with urllib.request.urlopen(req, timeout=15) as resp:
    sse = resp.read().decode('utf-8')
checks['gateway_sse_ok'] = ('hello-f04' in sse and '[DONE]' in sse)

# 3. Outbound HTTP through rewritten host HTTP_PROXY
with urllib.request.urlopen('http://f04-outbound.test/ping', timeout=15) as resp:
    px_body = resp.read().decode('utf-8')
checks['proxy_ok'] = ('PROXIED-OK:http://f04-outbound.test/ping' in px_body)

# 4. Controlled inbound port forward listener
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(('0.0.0.0', 18765))
srv.listen(2)
srv.settimeout(20)
print('F04_FWD_READY', flush=True)
conn, _ = srv.accept()
data = conn.recv(64)
conn.sendall(b'PONG:' + data)
conn.close()
srv.close()
checks['fwd_received'] = data.decode('utf-8', errors='replace')

import json
print('F04_JSON_BEGIN:' + json.dumps(checks) + ':F04_JSON_END', flush=True)
"""
    (ws_dir / 'probe.py').write_text(guest_probe.strip() + '\n', encoding='utf-8')

    pwsh = shutil.which('pwsh') or 'pwsh.exe'
    cmd = (
        f'"{pwsh}" -NoLogo -NoProfile -ExecutionPolicy Bypass -File "{SCRIPT}" '
        f'-EnvName f04-smoke -Runtime "{rt}" -Assets "{assets}" '
        f'-ShareRw "{ws_dir}" -Forward "127.0.0.1:{fwd_host_port}={fwd_guest_port}" '
        f'-PassEnv "F04_TEST_API_KEY" '
        f'-Env "FUI_GRAPHICS=sixel;;F04_GATEWAY=http://host.chrix.internal:{gw_port}/v1" '
        f'-Proxy "http://127.0.0.1:{px_port}" '
        f'-Command "python3 probe.py" -NoPauseOnError'
    )
    fake_localappdata = work_dir / 'localappdata-smoke'
    (fake_localappdata / 'FuFuCode').mkdir(parents=True, exist_ok=True)
    (fake_localappdata / 'FuFuCode' / 'chrix-magpie-sync.json').write_text(json.dumps({
        'schemaVersion': 1,
        'endpoint': {
            'providerName': 'Magpie',
            'baseUrl': f'http://127.0.0.1:{gw_port}/v1',
            'apiKeyEnvironmentVariable': 'MAGPIE_API_KEY',
            'models': ['f04-mock-model', 'f04-extra-model'],
            'api': 'openai-completions',
        },
        'thinkingLevel': 'high',
    }), encoding='utf-8')
    child_env = os.environ.copy()
    child_env['CHRIX_HOME'] = str(home_dir)
    child_env['LOCALAPPDATA'] = str(fake_localappdata)
    child_env['CHRIX_FUI_LINUX_ROOT'] = ''
    child_env['F04_TEST_API_KEY'] = api_key
    child_env['F04_UNLISTED_SECRET'] = 'must-not-leak-into-guest'
    child_env['WT_SESSION'] = 'f04-conpty-wt-guid'
    child_env['TERM_PROGRAM'] = 'Windows_Terminal'

    t0 = time.monotonic()
    pty = ConPtySession(cmd, str(ROOT), child_env, cols=120, rows=34)
    fwd_reply = b''
    try:
        idx = pty.wait_for(b'F04_FWD_READY', timeout=60.0)
        assert idx >= 0, f'did not see F04_FWD_READY in ConPTY output:\n{strip_ansi(pty.output_text())}'

        # Connect from host to controlled loopback forward 127.0.0.1:<fwd_host_port>
        with socket.create_connection(('127.0.0.1', fwd_host_port), timeout=10) as s:
            s.sendall(b'f04-fwd-ping')
            fwd_reply = s.recv(64)

        exit_code = pty.wait(timeout=35.0)
        raw_out = pty.output_text()
    finally:
        pty.close()
        gw_srv.shutdown()
        px_srv.shutdown()

    elapsed_s = round(time.monotonic() - t0, 2)
    clean_out = strip_ansi(raw_out)
    assert exit_code == 0, f'chrix-terminal.ps1 exited {exit_code}:\n{clean_out}'
    m = re.search(r'F04_JSON_BEGIN:(\{.*?\}):F04_JSON_END', clean_out, re.S)
    assert m, f'missing F04_JSON marker in output:\n{clean_out}'
    checks = json.loads(m.group(1))

    assert checks['user'] == 'mio' and checks['host'] == 'NaiLoong', checks
    assert checks['chrix_guest'] == '1', checks
    assert checks['magpie_mode_0600'] is True and checks['magpie_provider'] == 'Magpie', checks
    assert checks['magpie_base_url'] == f'http://host.chrix.internal:{gw_port}/v1', checks
    assert checks['magpie_models'] == ['f04-mock-model', 'f04-extra-model'] and checks['magpie_thinking'] == 'high', checks
    assert checks['magpie_stage_cleaned'] is True, checks
    assert checks['cwd'] == checks['ws_env'] and checks['ws_env'].startswith('/mnt/'), checks
    assert checks['share_mode'] == 'rw', checks
    assert checks['wt_session'] == 'f04-conpty-wt-guid' and checks['term_program'] == 'Windows_Terminal', checks
    assert checks['term'] == 'xterm-256color' and checks['colorterm'] == 'truecolor', checks
    assert checks['api_key_ok'] is True and checks['unlisted_absent'] is True, checks
    assert checks['fui_graphics'] == 'sixel', checks
    assert checks['http_proxy'] == f'http://host.chrix.internal:{px_port}', checks
    assert 'host.chrix.internal' in checks['no_proxy'], checks
    assert checks['next_sh_unlinked'] is True, checks
    assert checks['seed_ok'] is True, checks
    assert checks['gateway_sse_ok'] is True, checks
    assert checks['proxy_ok'] is True, checks
    assert fwd_reply == b'PONG:f04-fwd-ping' and checks['fwd_received'] == 'f04-fwd-ping', (fwd_reply, checks)

    # Verify host sees file written by guest on --share-rw workspace
    guest_file = ws_dir / 'guest-wrote.txt'
    assert guest_file.exists() and guest_file.read_text(encoding='utf-8') == 'guest-f04-rw-verified'

    # Verify gateway and proxy actually received host-side hits
    assert any(h['path'] == '/v1/chat/completions' and h['auth'] == f'Bearer {api_key}' for h in gw_hits), gw_hits
    assert any('f04-outbound.test/ping' in p for p in px_hits), px_hits

    # Verify VM returned cleanly to `stopped`
    list_r = subprocess.run(
        [str(rt / 'chrix.exe'), 'list'],
        env={**os.environ, 'CHRIX_HOME': str(home_dir), 'CHRIX_RUNTIME': str(rt / 'worker'), 'CHRIX_ASSETS': str(assets)},
        capture_output=True, text=True, timeout=15,
    )
    assert list_r.returncode == 0, list_r.stderr
    envs = json.loads(list_r.stdout)
    st = next((e['state'] for e in envs if e['Name'] == 'f04-smoke'), None)
    assert st == 'stopped', f'expected stopped after exit, got {st}'

    # Re-launch the SAME stopped environment with `-ShareRo` to verify stopped-env `configure` rebind,
    # strict read-only enforcement for interactive `mio`, and preservation of guest model selection across Magpie re-sync.
    ro_cmd = (
        f'"{pwsh}" -NoLogo -NoProfile -ExecutionPolicy Bypass -File "{SCRIPT}" '
        f'-EnvName f04-smoke -Runtime "{rt}" -Assets "{assets}" '
        f'-ShareRo "{ws_dir}" -Command "python3 -c \\"import json, os; '
        f'assert os.environ.get(\'CHRIX_SHARE_MODE\')==\'ro\'; '
        f'cfg=json.load(open(os.path.expanduser(\'~/.local/share/FuFuCode/settings.json\'))); '
        f'assert cfg.get(\'selectedModel\')==\'guest-picked-model\'; '
        f'assert cfg[\'endpoint\'].get(\'modelId\')==\'guest-picked-model\'; '
        f'open(\'/mnt/c/host-seed.txt\').read(); '
        f'ok=False; '
        f'exec(\'try:\\n open(\\\\\\"/mnt/c/ro-denied.txt\\\\\\", \\\\\\"w\\\\\\")\\nexcept OSError:\\n ok=True\'); '
        f'assert ok; print(\'F04_RO_PASS\')\\"" -NoPauseOnError'
    )
    pty_ro = ConPtySession(ro_cmd, str(ROOT), child_env, cols=100, rows=30)
    try:
        rc_ro = pty_ro.wait(timeout=45.0)
        ro_out = strip_ansi(pty_ro.output_text())
    finally:
        pty_ro.close()
    assert rc_ro == 0 and 'F04_RO_PASS' in ro_out, f'RO rebind failed rc={rc_ro}:\n{ro_out}'
    assert not (ws_dir / 'ro-denied.txt').exists(), 'ro share allowed host file write'

    # Exercise live Chrix auto-sync (initial install -> no-op hit -> upgrade + rollback retain/prune)
    fui_sync_root = work_dir / 'fui-linux-sync'
    for ver, tag in [('2.4.98-smoke1', 'V1'), ('2.4.99-smoke2', 'V2'), ('2.4.100-smoke3', 'V3')]:
        vdir = fui_sync_root / 'versions' / ver
        vdir.mkdir(parents=True, exist_ok=True)
        (vdir / 'fui').write_text(f'#!/bin/sh\necho FUI_{tag}_OK\n', encoding='utf-8', newline='\n')
        (vdir / 'fui.dll').write_bytes(tag.encode('ascii'))
        (vdir / 'FumoHost').write_text(f'#!/bin/sh\necho HOST_{tag}_OK\n', encoding='utf-8', newline='\n')
        (vdir / 'FumoHost.dll').write_bytes(tag.encode('ascii'))

    sync_env = {**child_env, 'CHRIX_FUI_LINUX_ROOT': str(fui_sync_root)}
    def _run_sync(check_cmd: str) -> str:
        c = (
            f'"{pwsh}" -NoLogo -NoProfile -ExecutionPolicy Bypass -File "{SCRIPT}" '
            f'-EnvName f04-smoke -Runtime "{rt}" -Assets "{assets}" '
            f'-Command "{check_cmd}" -NoPauseOnError'
        )
        p = ConPtySession(c, str(ROOT), sync_env, cols=100, rows=30)
        try:
            rc_s = p.wait(timeout=45.0)
            out_s = strip_ansi(p.output_text())
        finally:
            p.close()
        assert rc_s == 0, f'fuiSync step failed rc={rc_s}:\n{out_s}'
        return out_s

    probe_sh = 'fui && FumoHost && printf CUR=%s\\\\n $(cat /opt/fufucode-fui/.current) && ls -1 /opt/fufucode-fui/versions | tr \\\\n ,'
    (fui_sync_root / 'current.txt').write_text('2.4.98-smoke1', encoding='utf-8')
    s1 = _run_sync(probe_sh)
    assert 'syncing FuFuCode FUI (2.4.98-smoke1)' in s1 and 'FUI_V1_OK' in s1 and 'HOST_V1_OK' in s1 and 'CUR=2.4.98-smoke1' in s1, s1

    s1_hit = _run_sync('fui && printf CUR=%s\\\\n $(cat /opt/fufucode-fui/.current)')
    assert 'syncing FuFuCode FUI' not in s1_hit and 'FUI_V1_OK' in s1_hit and 'CUR=2.4.98-smoke1' in s1_hit, s1_hit

    (fui_sync_root / 'current.txt').write_text('2.4.99-smoke2', encoding='utf-8')
    s2 = _run_sync(probe_sh)
    assert 'FUI_V2_OK' in s2 and 'CUR=2.4.99-smoke2' in s2, s2

    (fui_sync_root / 'current.txt').write_text('2.4.100-smoke3', encoding='utf-8')
    s3 = _run_sync(probe_sh)
    assert 'FUI_V3_OK' in s3 and 'HOST_V3_OK' in s3 and 'CUR=2.4.100-smoke3' in s3, s3
    assert '2.4.99-smoke2' in s3 and '2.4.98-smoke1' not in s3, f'expected v2 rollback retained and v1 pruned: {s3}'

    return {
        'elapsed_s': elapsed_s,
        'checks': checks,
        'host_verified_guest_write': True,
        'ro_rebind_and_deny_ok': True,
        'fui_sync_lifecycle_ok': True,
        'host_forward_reply': fwd_reply.decode('utf-8'),
        'gateway_hits': len(gw_hits),
        'proxy_hits': len(px_hits),
        'final_state': st,
    }


def rmtree_force(path: Path) -> None:
    if not path.exists():
        return
    def _onexc(func, p, _err):
        os.chmod(p, stat.S_IWRITE)
        func(p)
    shutil.rmtree(path, onexc=_onexc)


def test_real_fufucode_fui(rt: Path, assets: Path, fui_home: Path, fui_env: str, work_dir: Path) -> dict:
    """End-to-end acceptance of real Linux .NET 11 FuFuCode FUI inside mio@NaiLoong via ConPTY."""
    ws_dir = work_dir / 'ws-fui'
    rmtree_force(ws_dir)
    ws_dir.mkdir(parents=True)
    (ws_dir / 'README.md').write_text('# F0.4 Chrix FUI Workspace\nHello from Windows host.\n', encoding='utf-8')
    (ws_dir / 'hello.py').write_text('print("hello-f04-workspace")\n', encoding='utf-8')
    # Initialize a real git repo on the host workspace to verify git ownership + FUI project integration.
    subprocess.run(['git', 'init', '-q'], cwd=str(ws_dir), check=True)
    subprocess.run(['git', 'config', 'user.email', 'mio@nailoong.local'], cwd=str(ws_dir), check=True)
    subprocess.run(['git', 'config', 'user.name', 'mio'], cwd=str(ws_dir), check=True)
    subprocess.run(['git', 'add', '.'], cwd=str(ws_dir), check=True)
    subprocess.run(['git', 'commit', '-q', '-m', 'init'], cwd=str(ws_dir), check=True)

    fui_api_key = 'sk-f04-fui-live-key'
    gw_srv, gw_port, gw_hits = start_mock_gateway(fui_api_key)

    # Seed isolated FUI settings pointing at our live host mock gateway via host.chrix.internal.
    app_settings = {
        'version': 1,
        'selectedModel': 'f04-mock-model',
        'endpoint': {
            'providerName': 'F04MockGateway',
            'baseUrl': f'http://host.chrix.internal:{gw_port}/v1',
            'modelId': 'f04-mock-model',
            'apiKeyEnvironmentVariable': 'F04_FUI_API_KEY',
            'models': ['f04-mock-model'],
            'api': 'openai-completions',
        },
        'autoCheckUpdates': False,
    }
    fui_settings = {
        'version': 2,
        'enterScheme': 'send',
        'notificationSound': False,
        'autoTitleMode': 'off',
        'keyboardProtocol': 'kitty',
    }
    (ws_dir / '.f04-app-settings.json').write_text(json.dumps(app_settings, indent=2), encoding='utf-8')
    (ws_dir / '.f04-fui-settings.json').write_text(json.dumps(fui_settings, indent=2), encoding='utf-8')

    # Bootstrap script inside workspace (runs as mio before exec-ing real `fui`):
    # checks `git status` ownership, installs settings in /home/mio/.fufucode-f04, and launches real `fui`.
    boot_sh = (
        'set -e\n'
        'git status --short >/dev/null\n'
        'printf "F04_GIT_OWNERSHIP_OK\\n"\n'
        'rm -rf /home/mio/.fufucode-f04\n'
        'mkdir -p /home/mio/.fufucode-f04/fui\n'
        'cp /mnt/c/.f04-app-settings.json /home/mio/.fufucode-f04/settings.json\n'
        'cp /mnt/c/.f04-fui-settings.json /home/mio/.fufucode-f04/fui/settings.json\n'
        'exec /opt/fufucode-fui/fui --project /mnt/c --app-data /home/mio/.fufucode-f04 --no-checkpoints\n'
    )
    (ws_dir / '.f04-launch-fui.sh').write_text(boot_sh, encoding='utf-8', newline='\n')

    pwsh = shutil.which('pwsh') or 'pwsh.exe'
    cmd = (
        f'"{pwsh}" -NoLogo -NoProfile -ExecutionPolicy Bypass -File "{SCRIPT}" '
        f'-EnvName {fui_env} -Runtime "{rt}" -Assets "{assets}" '
        f'-ShareRw "{ws_dir}" -PassEnv "F04_FUI_API_KEY" '
        f'-Env "FUI_GRAPHICS=off;;FUFUCODE_DATA_ROOT=/home/mio/.fufucode-f04" '
        f'-Command "bash /mnt/c/.f04-launch-fui.sh" -NoPauseOnError'
    )
    child_env = os.environ.copy()
    child_env['CHRIX_HOME'] = str(fui_home)
    child_env['F04_FUI_API_KEY'] = fui_api_key
    child_env['WT_SESSION'] = 'f04-real-fui-wt-session'
    child_env['TERM_PROGRAM'] = 'Windows_Terminal'

    t0 = time.monotonic()
    pty = ConPtySession(cmd, str(ROOT), child_env, cols=120, rows=34)
    metrics: dict = {}
    try:
        # 1. Wait for git ownership check + FUI full-screen startup (alt-screen + SGR mouse + UI render)
        assert pty.wait_for(b'F04_GIT_OWNERSHIP_OK', timeout=45.0) >= 0, f'missing git ownership ok:\n{strip_ansi(pty.output_text())}'
        alt_end = pty.wait_for(b'\x1b[?1049h', timeout=60.0)
        assert alt_end >= 0, f'FUI did not enter alt-screen:\n{strip_ansi(pty.output_text())}'
        alt_start = max(0, alt_end - len(b'\x1b[?1049h'))
        t_alt = round(time.monotonic() - t0, 2)
        metrics['alt_screen_s'] = t_alt

        # Give FUI a moment to paint its initial truecolor frame inside alt-screen
        deadline = time.monotonic() + 25.0
        ready_tok = '就绪'.encode('utf-8')
        while time.monotonic() < deadline:
            after_alt = pty.output_bytes()[alt_start:]
            if (b'\x1b[?1006h' in after_alt
                    and (b'\x1b[38;2;' in after_alt or b'\x1b[48;2;' in after_alt)
                    and (b'f04-mock-model' in after_alt or ready_tok in after_alt or b'FUMO' in after_alt)):
                break
            time.sleep(0.15)
        raw_after_start = pty.output_bytes()[alt_start:]
        metrics['startup_bytes'] = len(raw_after_start)
        metrics['has_alt_screen_enter'] = b'\x1b[?1049h' in raw_after_start
        metrics['has_sgr_mouse_enable'] = b'\x1b[?1006h' in raw_after_start
        metrics['has_truecolor'] = (b'\x1b[38;2;' in raw_after_start or b'\x1b[48;2;' in raw_after_start)

        # 2. Keyboard interaction: F1 help overlay -> Esc
        pos1 = len(pty.output_bytes())
        pty.write(b'\x1bOP')  # F1
        time.sleep(0.8)
        help_bytes = pty.output_bytes()[pos1:]
        metrics['f1_help_rendered_bytes'] = len(help_bytes)
        pty.write(b'\x1b')    # Esc
        time.sleep(0.5)

        # 3. Keyboard interaction: Ctrl+P command palette -> Esc
        pos2 = len(pty.output_bytes())
        pty.write(b'\x10')    # Ctrl+P
        time.sleep(0.8)
        palette_bytes = pty.output_bytes()[pos2:]
        metrics['ctrl_p_palette_rendered_bytes'] = len(palette_bytes)
        pty.write(b'\x1b')    # Esc
        time.sleep(0.5)

        # 4. SGR mouse click on status bar (`▣ 完全访问` at col 12, row 34) + scroll wheel interaction
        pos3 = len(pty.output_bytes())
        pty.write(b'\x1b[<0;12;34M\x1b[<0;12;34m')
        time.sleep(0.6)
        pty.write(b'\x1b[<64;40;12M\x1b[<65;40;12M')  # wheel up + down
        time.sleep(0.6)
        mouse_chunk = strip_ansi(pty.output_bytes()[pos3:].decode('utf-8', errors='replace'))
        metrics['mouse_interaction_bytes'] = len(pty.output_bytes()) - pos3
        metrics['mouse_opened_mode_picker'] = ('执行模式' in mouse_chunk)
        pty.write(b'\x1b')  # close picker opened by status bar click
        time.sleep(0.5)

        # 5. Live ConPTY resize (SIGWINCH) 120x34 -> 100x28 -> 120x34
        pos4 = len(pty.output_bytes())
        pty.resize(100, 28)
        time.sleep(0.8)
        pty.resize(120, 34)
        time.sleep(0.8)
        metrics['resize_redraw_bytes'] = len(pty.output_bytes()) - pos4

        # 6. Slash command `/doctor` via keyboard + Enter (first Enter accepts completion, second executes)
        pos5 = len(pty.output_bytes())
        pty.write(b'/doctor')
        time.sleep(0.4)
        pty.write(b'\r')
        time.sleep(0.5)
        pty.write(b'\r')
        doc_deadline = time.monotonic() + 8.0
        while time.monotonic() < doc_deadline:
            chunk = strip_ansi(pty.output_bytes()[pos5:].decode('utf-8', errors='replace'))
            if 'Windows Terminal' in chunk or 'windows-terminal' in chunk or 'xterm-256color' in chunk:
                break
            time.sleep(0.2)
        doc_chunk = strip_ansi(pty.output_bytes()[pos5:].decode('utf-8', errors='replace'))
        metrics['doctor_rendered_bytes'] = len(pty.output_bytes()) - pos5
        metrics['doctor_detected_wt'] = ('Windows Terminal' in doc_chunk or 'windows-terminal' in doc_chunk)

        # Clear composer if anything remains before sending a real chat turn
        pty.write(b'\x1b')
        time.sleep(0.2)
        pty.write(b'\x15')  # Ctrl+U kill line
        time.sleep(0.2)

        # 7. Real chat turn hitting host mock OpenAI SSE gateway (`http://host.chrix.internal:<gw_port>/v1/chat/completions`)
        pos6 = len(pty.output_bytes())
        pty.write(b'ping chrix f04')
        time.sleep(0.3)
        pty.write(b'\r')
        gw_deadline = time.monotonic() + 20.0
        saw_delta = False
        while time.monotonic() < gw_deadline:
            chunk = pty.output_bytes()[pos6:]
            if b'hello-f04-chrix-live' in chunk:
                saw_delta = True
                # Wait for FUMO turn to settle back to idle (`就绪`) so Ctrl+D exits immediately without ask-on-busy modal.
                tail_pos = chunk.rfind(b'hello-f04-chrix-live')
                if '就绪'.encode('utf-8') in chunk[tail_pos:]:
                    break
            time.sleep(0.15)
        time.sleep(0.3)
        turn_chunk = pty.output_bytes()[pos6:]
        metrics['gateway_turn_rendered'] = saw_delta
        metrics['gateway_hits'] = list(gw_hits)

        # Dump stripped transcript log to work_dir for diagnostics
        (work_dir / 'fui-capture.log').write_text(
            strip_ansi(pty.output_bytes().decode('utf-8', errors='replace')),
            encoding='utf-8',
        )

        # 8. Clean exit via Ctrl+D (clear any focus/draft with Esc first, then Ctrl+D)
        pty.write(b'\x1b')
        time.sleep(0.3)
        pty.write(b'\x04')
        exit_code = pty.wait(timeout=35.0)
        full_raw = pty.output_bytes()
    finally:
        pty.close()
        gw_srv.shutdown()

    metrics['elapsed_s'] = round(time.monotonic() - t0, 2)
    metrics['exit_code'] = exit_code
    metrics['has_alt_screen_exit'] = b'\x1b[?1049l' in full_raw
    metrics['has_sgr_mouse_disable'] = b'\x1b[?1006l' in full_raw
    metrics['total_output_bytes'] = len(full_raw)

    # Verify VM returned cleanly to `stopped`
    list_r = subprocess.run(
        [str(rt / 'chrix.exe'), 'list'],
        env={**os.environ, 'CHRIX_HOME': str(fui_home), 'CHRIX_RUNTIME': str(rt / 'worker'), 'CHRIX_ASSETS': str(assets)},
        capture_output=True, text=True, timeout=15,
    )
    assert list_r.returncode == 0, list_r.stderr
    envs = json.loads(list_r.stdout)
    st = next((e['state'] for e in envs if e['Name'] == fui_env), None)
    metrics['final_state'] = st

    assert exit_code == 0, f'FUI exited {exit_code}: metrics={metrics}\ntail={strip_ansi(full_raw[-4000:].decode("utf-8", errors="replace"))}'
    assert metrics['has_alt_screen_enter'] and metrics['has_alt_screen_exit'], metrics
    assert metrics['has_sgr_mouse_enable'] and metrics['has_sgr_mouse_disable'], metrics
    assert metrics['has_truecolor'], metrics
    assert metrics['f1_help_rendered_bytes'] > 100, metrics
    assert metrics['ctrl_p_palette_rendered_bytes'] > 100, metrics
    assert metrics['mouse_interaction_bytes'] > 500 and metrics['mouse_opened_mode_picker'], metrics
    assert metrics['resize_redraw_bytes'] > 100, metrics
    assert metrics['doctor_rendered_bytes'] > 100 and metrics['doctor_detected_wt'], metrics
    assert metrics['gateway_turn_rendered'], f'FUI did not render mock gateway reply: metrics={metrics}'
    assert any(h['method'] == 'POST' and h['path'] == '/v1/chat/completions' and h['auth'] == f'Bearer {fui_api_key}' for h in gw_hits), gw_hits
    assert st == 'stopped', f'expected stopped, got {st}'
    return metrics


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument('--runtime', required=True, help='Path to Chrix runtime root containing chrix.exe and worker/')
    ap.add_argument('--assets', required=True, help='Path to amd64 assets manifest.json')
    ap.add_argument('--work-dir', default='', help='Isolated scratch directory (defaults to a temp dir)')
    ap.add_argument('--fui-home', default='', help='Optional isolated CHRIX_HOME containing pre-staged .NET 11 + FUI env')
    ap.add_argument('--fui-env', default='f04-fui', help='Environment name inside --fui-home')
    ap.add_argument('--only-fui', action='store_true', help='Run only stage 3 (real FuFuCode FUI)')
    args = ap.parse_args()

    rt = Path(args.runtime).resolve()
    assets = Path(args.assets).resolve()
    work_dir = Path(args.work_dir).resolve() if args.work_dir else Path(tempfile.mkdtemp(prefix='chrix-f04-'))
    work_dir.mkdir(parents=True, exist_ok=True)

    total = 3 if args.fui_home else 2
    out = {}
    if not args.only_fui:
        print(f'[1/{total}] Testing F0.4 fail-closed guards, -PrintPlan, and -InstallProfile preservation...', flush=True)
        out['guards_and_profile'] = test_security_guards_and_plan(rt, assets, work_dir)
        print('  PASS: guards, -PrintPlan, and -InstallProfile', flush=True)

        print(f'[2/{total}] Testing real Windows ConPTY launch via tools/chrix-terminal.ps1 (RW/RO/proxy/gateway/forward)...', flush=True)
        out['conpty_launch'] = test_conpty_thin_launch(rt, assets, work_dir)
        print(f"  PASS: ConPTY end-to-end launch ({out['conpty_launch']['elapsed_s']}s, final_state={out['conpty_launch']['final_state']})", flush=True)

    if args.fui_home:
        print(f'[3/{total}] Testing real FuFuCode FUI end-to-end inside mio@NaiLoong via ConPTY...', flush=True)
        out['real_fufucode_fui'] = test_real_fufucode_fui(rt, assets, Path(args.fui_home).resolve(), args.fui_env, work_dir)
        print(f"  PASS: real FuFuCode FUI end-to-end ({out['real_fufucode_fui']['elapsed_s']}s, exit={out['real_fufucode_fui']['exit_code']}, gateway_turn={out['real_fufucode_fui']['gateway_turn_rendered']})", flush=True)

    print(json.dumps(out, indent=2, ensure_ascii=False))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
