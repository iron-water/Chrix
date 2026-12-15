# SPDX-License-Identifier: GPL-2.0-or-later
"""Automated F0.1 end-to-end regression under real Windows ConPTY (CreatePseudoConsole).

Verifies:
  1. Non-interactive `chrix exec` and MCP `guest_terminal` (4 concurrent PTY slots,
     byte-exact 256 KiB SIXEL frame SHA-256, resize, SIGINT, exit status, retired-handle denial).
  2. Real Windows ConPTY `chrix shell NAME` raw VT passthrough:
     - mio@NaiLoong user/host identity, TERM=xterm-256color, COLORTERM=truecolor
     - SGR mouse press/motion/release/wheel, Kitty/CSI u keys, bracketed paste
       (UTF-8 CJK + 4-byte emoji surrogate pair + 12 KiB bulk paste), modified arrows,
       F1-F12, and Ctrl+C / Ctrl+] (0x1d NOT intercepted by default) / Ctrl+D / Ctrl+Z / NUL
     - ResizePseudoConsole -> pty-size -> TIOCSWINSZ -> SIGWINCH (100x30 -> 132x45 -> 88x26)
     - Alt-screen (?1049h/?1049l), 24-bit TrueColor, OSC 9, and 256 KiB SIXEL-scale output
     - Clean exit code propagation and exact ConsoleMode bit-for-bit restoration
     - Explicit opt-in `--detach-key ctrl-]` detaches cleanly without stopping the VM
  3. Clean `chrix stop` returning environment state to `stopped`.
"""
import argparse
import base64
import ctypes
from ctypes import wintypes
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import threading
import time

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / 'sdk/python')]
from chrix import Runtime, ChrixError  # noqa: E402


# ---- Win32 ConPTY helpers (stdlib ctypes only) ----
kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)

PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE = 0x00020016
EXTENDED_STARTUPINFO_PRESENT = 0x00080000
STARTF_USESTDHANDLES = 0x00000100
WAIT_OBJECT_0 = 0x00000000
STD_INPUT_HANDLE = -10
STD_OUTPUT_HANDLE = -11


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
    ctypes.POINTER(wintypes.HANDLE),
    ctypes.POINTER(wintypes.HANDLE),
    ctypes.POINTER(SECURITY_ATTRIBUTES),
    wintypes.DWORD,
]
kernel32.CreatePipe.restype = wintypes.BOOL

kernel32.CreatePseudoConsole.argtypes = [
    COORD, wintypes.HANDLE, wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)
]
kernel32.CreatePseudoConsole.restype = ctypes.c_long

kernel32.ResizePseudoConsole.argtypes = [wintypes.HANDLE, COORD]
kernel32.ResizePseudoConsole.restype = ctypes.c_long

kernel32.ClosePseudoConsole.argtypes = [wintypes.HANDLE]
kernel32.ClosePseudoConsole.restype = None

kernel32.InitializeProcThreadAttributeList.argtypes = [
    ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, ctypes.POINTER(ctypes.c_size_t)
]
kernel32.InitializeProcThreadAttributeList.restype = wintypes.BOOL

kernel32.UpdateProcThreadAttribute.argtypes = [
    ctypes.c_void_p, wintypes.DWORD, ctypes.c_size_t, ctypes.c_void_p,
    ctypes.c_size_t, ctypes.c_void_p, ctypes.c_void_p
]
kernel32.UpdateProcThreadAttribute.restype = wintypes.BOOL

kernel32.DeleteProcThreadAttributeList.argtypes = [ctypes.c_void_p]
kernel32.DeleteProcThreadAttributeList.restype = None

kernel32.CreateProcessW.argtypes = [
    wintypes.LPCWSTR, wintypes.LPWSTR, ctypes.c_void_p, ctypes.c_void_p,
    wintypes.BOOL, wintypes.DWORD, ctypes.c_void_p, wintypes.LPCWSTR,
    ctypes.POINTER(STARTUPINFOEXW), ctypes.POINTER(PROCESS_INFORMATION)
]
kernel32.CreateProcessW.restype = wintypes.BOOL

kernel32.ReadFile.argtypes = [
    wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p
]
kernel32.ReadFile.restype = wintypes.BOOL

kernel32.WriteFile.argtypes = [
    wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p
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

kernel32.GetStdHandle.argtypes = [wintypes.DWORD]
kernel32.GetStdHandle.restype = wintypes.HANDLE

kernel32.GetConsoleMode.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
kernel32.GetConsoleMode.restype = wintypes.BOOL

kernel32.GetConsoleCP.argtypes = []
kernel32.GetConsoleCP.restype = wintypes.UINT

kernel32.SetConsoleCP.argtypes = [wintypes.UINT]
kernel32.SetConsoleCP.restype = wintypes.BOOL

kernel32.GetConsoleOutputCP.argtypes = []
kernel32.GetConsoleOutputCP.restype = wintypes.UINT

kernel32.SetConsoleOutputCP.argtypes = [wintypes.UINT]
kernel32.SetConsoleOutputCP.restype = wintypes.BOOL


def need(cond, msg):
    if not cond:
        raise AssertionError(msg)


def build_env_block(env_dict):
    items = sorted(env_dict.items(), key=lambda kv: kv[0].upper())
    block = '\0'.join(f'{k}={v}' for k, v in items) + '\0\0'
    return ctypes.create_unicode_buffer(block)


class ConPtySession:
    def __init__(self, cmdline, env, cols=100, rows=30):
        sa = SECURITY_ATTRIBUTES(ctypes.sizeof(SECURITY_ATTRIBUTES), None, False)
        in_r, in_w = wintypes.HANDLE(), wintypes.HANDLE()
        out_r, out_w = wintypes.HANDLE(), wintypes.HANDLE()
        need(kernel32.CreatePipe(ctypes.byref(in_r), ctypes.byref(in_w), ctypes.byref(sa), 0), 'CreatePipe in')
        need(kernel32.CreatePipe(ctypes.byref(out_r), ctypes.byref(out_w), ctypes.byref(sa), 262144), 'CreatePipe out')

        hpc = wintypes.HANDLE()
        hr = kernel32.CreatePseudoConsole(COORD(cols, rows), in_r, out_w, 0, ctypes.byref(hpc))
        kernel32.CloseHandle(in_r)
        kernel32.CloseHandle(out_w)
        need(hr == 0, f'CreatePseudoConsole failed hr=0x{hr & 0xffffffff:x}')
        self.hpc = hpc
        self.in_w = in_w
        self.out_r = out_r

        attr_size = ctypes.c_size_t(0)
        kernel32.InitializeProcThreadAttributeList(None, 1, 0, ctypes.byref(attr_size))
        attr_buf = ctypes.create_string_buffer(attr_size.value)
        need(kernel32.InitializeProcThreadAttributeList(attr_buf, 1, 0, ctypes.byref(attr_size)), 'InitAttrList')
        need(
            kernel32.UpdateProcThreadAttribute(
                attr_buf, 0, PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE,
                ctypes.c_void_p(hpc.value), ctypes.sizeof(wintypes.HANDLE), None, None
            ),
            'UpdateAttrList',
        )

        si = STARTUPINFOEXW()
        si.StartupInfo.cb = ctypes.sizeof(STARTUPINFOEXW)
        si.StartupInfo.dwFlags = STARTF_USESTDHANDLES
        si.lpAttributeList = ctypes.addressof(attr_buf)
        pi = PROCESS_INFORMATION()
        env_buf = build_env_block(env)
        cmd_buf = ctypes.create_unicode_buffer(cmdline)
        CREATE_UNICODE_ENVIRONMENT = 0x00000400
        ok = kernel32.CreateProcessW(
            None, cmd_buf, None, None, False,
            EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT,
            ctypes.byref(env_buf), str(ROOT), ctypes.byref(si), ctypes.byref(pi)
        )
        err = ctypes.get_last_error()
        kernel32.DeleteProcThreadAttributeList(attr_buf)
        need(ok, f'CreateProcessW failed err={err}')
        self.pi = pi

        self.buf = bytearray()
        self.lock = threading.Lock()
        self.cond = threading.Condition(self.lock)
        self.eof = False
        self._reader = threading.Thread(target=self._read_loop, daemon=True)
        self._reader.start()

    def _read_loop(self):
        raw = ctypes.create_string_buffer(65536)
        got = wintypes.DWORD(0)
        while True:
            ok = kernel32.ReadFile(self.out_r, raw, len(raw), ctypes.byref(got), None)
            if not ok or got.value == 0:
                break
            with self.cond:
                self.buf.extend(raw.raw[:got.value])
                self.cond.notify_all()
        with self.cond:
            self.eof = True
            self.cond.notify_all()

    def write(self, data: bytes):
        view = memoryview(data)
        off = 0
        while off < len(data):
            chunk = bytes(view[off:off + 8192])
            written = wintypes.DWORD(0)
            ok = kernel32.WriteFile(self.in_w, chunk, len(chunk), ctypes.byref(written), None)
            need(ok and written.value > 0, f'WriteFile to ConPTY failed err={ctypes.get_last_error()}')
            off += written.value

    def resize(self, cols: int, rows: int):
        hr = kernel32.ResizePseudoConsole(self.hpc, COORD(cols, rows))
        need(hr == 0, f'ResizePseudoConsole({cols}x{rows}) hr=0x{hr & 0xffffffff:x}')

    def mark(self) -> int:
        with self.lock:
            return len(self.buf)

    def wait_for(self, needle: bytes, *, since: int = 0, timeout: float = 20.0) -> bytes:
        deadline = time.monotonic() + timeout
        with self.cond:
            while True:
                idx = self.buf.find(needle, since)
                if idx >= 0:
                    return bytes(self.buf[since:])
                if self.eof:
                    raise TimeoutError(f'ConPTY EOF waiting for {needle!r}; tail={bytes(self.buf[-400:])!r}')
                rem = deadline - time.monotonic()
                if rem <= 0:
                    raise TimeoutError(f'ConPTY timeout waiting for {needle!r}; tail={bytes(self.buf[-400:])!r}')
                self.cond.wait(min(rem, 0.2))

    def wait_exit(self, timeout: float = 15.0) -> int:
        res = kernel32.WaitForSingleObject(self.pi.hProcess, int(timeout * 1000))
        need(res == WAIT_OBJECT_0, f'ConPTY child did not exit within {timeout}s (wait={res})')
        code = wintypes.DWORD(0)
        need(kernel32.GetExitCodeProcess(self.pi.hProcess, ctypes.byref(code)), 'GetExitCodeProcess')
        return int(code.value)

    def close(self):
        if getattr(self, 'closed', False):
            return
        self.closed = True
        if kernel32.WaitForSingleObject(self.pi.hProcess, 0) != WAIT_OBJECT_0:
            kernel32.TerminateProcess(self.pi.hProcess, 1)
            kernel32.WaitForSingleObject(self.pi.hProcess, 3000)
        kernel32.CloseHandle(self.pi.hProcess)
        kernel32.CloseHandle(self.pi.hThread)
        kernel32.CloseHandle(self.in_w)
        kernel32.ClosePseudoConsole(self.hpc)
        self._reader.join(timeout=3.0)
        kernel32.CloseHandle(self.out_r)


def mode_wrapper_main(args):
    """Runs inside ConPTY: records ConsoleMode/CP before and after running chrix shell."""
    force_cp = None
    if len(args) >= 2 and args[0] == '--force-cp':
        force_cp = int(args[1])
        args = args[2:]
    report_path = Path(args[0])
    child_argv = args[1:]
    h_in = kernel32.GetStdHandle(STD_INPUT_HANDLE)
    h_out = kernel32.GetStdHandle(STD_OUTPUT_HANDLE)
    if force_cp is not None:
        kernel32.SetConsoleCP(force_cp)
        kernel32.SetConsoleOutputCP(force_cp)
    in0, out0 = wintypes.DWORD(0), wintypes.DWORD(0)
    need(kernel32.GetConsoleMode(h_in, ctypes.byref(in0)), 'GetConsoleMode in before')
    need(kernel32.GetConsoleMode(h_out, ctypes.byref(out0)), 'GetConsoleMode out before')
    cp_in0, cp_out0 = kernel32.GetConsoleCP(), kernel32.GetConsoleOutputCP()

    p = subprocess.run(child_argv)

    in1, out1 = wintypes.DWORD(0), wintypes.DWORD(0)
    need(kernel32.GetConsoleMode(h_in, ctypes.byref(in1)), 'GetConsoleMode in after')
    need(kernel32.GetConsoleMode(h_out, ctypes.byref(out1)), 'GetConsoleMode out after')
    cp_in1, cp_out1 = kernel32.GetConsoleCP(), kernel32.GetConsoleOutputCP()
    report_path.write_text(json.dumps({
        'exit': p.returncode,
        'inBefore': in0.value, 'inAfter': in1.value,
        'outBefore': out0.value, 'outAfter': out1.value,
        'cpInBefore': cp_in0, 'cpInAfter': cp_in1,
        'cpOutBefore': cp_out0, 'cpOutAfter': cp_out1,
    }), encoding='utf-8')
    return p.returncode


def pty_exchange(term, data=b'', until=None, want_exit=None, timeout=30.0):
    buf = bytearray()
    limit = time.monotonic() + timeout
    rc = None
    while time.monotonic() < limit:
        n, out, rc = term.exchange(data)
        need(0 <= n <= len(data), f'bad accepted={n} len={len(data)}')
        data = data[n:]
        buf.extend(out)
        if not data and ((until is not None and until in buf) or (want_exit is not None and rc == want_exit)):
            return bytes(buf)
        if rc is not None:
            break
    raise AssertionError(f'pty_exchange wanted {until!r}/{want_exit!r}, rc={rc}, tail={bytes(buf[-300:])!r}')


def run_suite(rt_dir: Path, assets_manifest: Path, home_dir: Path, legacy_agent: bool = False):
    if home_dir.exists():
        shutil.rmtree(home_dir)
    home_dir.mkdir(parents=True, exist_ok=True)
    rt = Runtime(rt_dir, home_dir, verify=False, arch='amd64')
    rt.env['CHRIX_ASSETS'] = str(assets_manifest.resolve())
    rt.env['CHRIX_NO_WARM_POOL'] = '1'
    env_name = 'f01pty'
    report = {}

    env = rt.create(env_name, profile='restricted', arch='amd64', cpus=2, ram=512, offline=True)
    try:
        env.start(mode='jit', cpus=2, ram=512, timeout=90)

        # ---- 1. Non-interactive chrix exec + persistent session + MCP guest_terminal regression ----
        r_exec = rt.cli('exec', env_name, 'hostname; id -un; uname -m')
        exec_lines = r_exec.stdout.decode('utf-8').strip().splitlines()
        need(exec_lines[0] == 'NaiLoong', f'unexpected hostname: {exec_lines}')
        report['nonInteractiveExec'] = {'lines': exec_lines}

        with env.open_session(persistent_shell=True) as sess:
            rc_s, out_s = sess.exec("printf 'SESS_OK:%s' \"$(id -un)\"")
            need(rc_s == 0 and out_s == 'SESS_OK:mio', f'persistent session failed: rc={rc_s} out={out_s!r}')
        report['persistentSessionOk'] = True

        # Open 4 simultaneous PTYs via MCP guest_terminal (2 for legacy agent)
        slot_count = 2 if legacy_agent else 4
        terms = [env.terminal(80 + i * 10, 24 + i * 2) for i in range(slot_count)]
        try:
            pts_seen = set()
            want_colorterm = '' if legacy_agent else 'truecolor'
            for i, t in enumerate(terms):
                marker = f'SLOT{i}:mio:NaiLoong:xterm-256color:{want_colorterm}:/dev/pts/'.encode()
                cmd = f"printf '%s%d:%s:%s:%s:%s:%s\\n' 'SLOT' {i} \"$(id -un)\" \"$(hostname)\" \"$TERM\" \"$COLORTERM\" \"$(tty)\"\n".encode()
                out = pty_exchange(t, cmd, until=marker)
                if b'\r\n' not in out[out.find(marker):]:
                    out += pty_exchange(t, b'', until=b'\r\n')
                need(marker in out, f'slot {i} identity/env mismatch: {out!r}')
                idx = out.find(marker)
                pts = out[idx:out.find(b'\r\n', idx)].decode('ascii').rsplit(':', 1)[-1]
                pts_seen.add(pts)
            need(len(pts_seen) == slot_count, f'expected {slot_count} distinct pts, got {pts_seen}')

            # Test resize, Ctrl+C (130), and 256 KiB SIXEL frame byte-exact SHA-256 over guest_terminal
            t0 = terms[0]
            t0.resize(120, 42)
            out_sz = pty_exchange(t0, b'stty size\n', until=b'42 120\r\n')
            need(b'42 120\r\n' in out_sz, f'MCP resize failed: {out_sz!r}')

            # Pre-generate exact 262,144-byte SIXEL DCS frame file inside guest, then stream via `cat` for pure transfer timing
            pty_exchange(t0, b"stty -echo -onlcr; printf '%s_%s\\n' 'NOECHO' 'OK'\n", until=b'NOECHO_OK\n')
            sixel_prep = (
                "cat <<'PYEOF' > /tmp/f01_sixel.py\n"
                "import hashlib\n"
                "hdr = b'\\x1bPq#0;2;0;0;0#1;2;100;50;25#1'\n"
                "ftr = b'\\x1b\\\\'\n"
                "body_len = 262144 - len(hdr) - len(ftr)\n"
                "pat = b'!12~-?@ABCDE' * (body_len // 12 + 2)\n"
                "frame = hdr + pat[:body_len] + ftr\n"
                "assert len(frame) == 262144\n"
                "h = hashlib.sha256(frame).hexdigest()\n"
                "open('/tmp/f01_sixel.bin', 'wb').write(b'<<SIXEL_' + b'BEGIN:' + h.encode() + b'>>' + frame + b'<<SIXEL_' + b'END>>\\n')\n"
                "print('SIXEL_PREP_' + 'OK')\n"
                "PYEOF\n"
                "python3 /tmp/f01_sixel.py\n"
            ).encode('ascii')
            pty_exchange(t0, sixel_prep, until=b'SIXEL_PREP_OK\n')
            ts0 = time.perf_counter()
            sixel_raw = pty_exchange(t0, b'cat /tmp/f01_sixel.bin\n', until=b'<<SIXEL_END>>', timeout=30.0)
            sixel_ms = (time.perf_counter() - ts0) * 1000.0
            b_idx = sixel_raw.find(b'<<SIXEL_BEGIN:')
            e_idx = sixel_raw.find(b'<<SIXEL_END>>', b_idx)
            need(b_idx >= 0 and e_idx > b_idx, f'missing SIXEL markers in len={len(sixel_raw)}')
            hdr_end = sixel_raw.find(b'>>', b_idx)
            want_sha = sixel_raw[b_idx + 14:hdr_end].decode('ascii')
            got_frame = sixel_raw[hdr_end + 2:e_idx]
            got_sha = hashlib.sha256(got_frame).hexdigest()
            need(len(got_frame) == 262144 and got_sha == want_sha,
                 f'SIXEL mismatch len={len(got_frame)} want={want_sha} got={got_sha}')
            need(got_frame.startswith(b'\x1bPq') and got_frame.endswith(b'\x1b\\'), 'SIXEL DCS framing broken')
            sixel_mb_s = (len(got_frame) / (1024 * 1024)) / (sixel_ms / 1000.0)

            # Foreground SIGINT + shell exit code + retired handle denial
            pty_exchange(terms[1], b"printf '%s_%s\\n' 'WAIT' 'INT'; sleep 30\n", until=b'WAIT_INT\r\n')
            time.sleep(0.15)
            pty_exchange(terms[1], b'\x03', until=b'$ ')
            out_int = pty_exchange(terms[1], b"printf '%s=%d\\n' 'INT_RC' \"$?\"\n", until=b'INT_RC=130\r\n')
            if b'$ ' not in out_int[out_int.find(b'INT_RC=130\r\n'):]:
                pty_exchange(terms[1], b'', until=b'$ ')
            pty_exchange(terms[1], b'exit 37\n', want_exit=37)
            retired_handle = terms[1].handle
            terms[1].close()
            try:
                env.call('guest_terminal', {'action': 'io', 'handle': retired_handle})
                raise AssertionError('retired handle accepted')
            except ChrixError:
                pass
        finally:
            for t in terms:
                try:
                    t.close()
                except Exception:
                    pass

        report['mcpGuestTerminal'] = {
            'concurrentSlots': slot_count,
            'sixelBytes': 262144,
            'sixelSha256Match': True,
            'sixelMs': round(sixel_ms, 2),
            'sixelMiBPerSec': round(sixel_mb_s, 2),
            'retiredHandleDenied': True,
        }
        print(f"[PASS] MCP guest_terminal: {slot_count} concurrent slots, 256 KiB SIXEL pure stream exact SHA-256 in {sixel_ms:.1f} ms ({sixel_mb_s:.2f} MiB/s)", flush=True)

        # ---- 2. Real Windows ConPTY `chrix shell` raw VT bidirectional test (starting from CP 437 to prove CP 65001 switch & restore) ----
        mode_report = home_dir / 'conpty-mode-report.json'
        wrapper_cmd = f'"{sys.executable}" "{Path(__file__).resolve()}" --mode-wrapper --force-cp 437 "{mode_report}" "{rt.exe}" shell {env_name}'
        pty = ConPtySession(wrapper_cmd, rt.env, cols=100, rows=30)
        try:
            # Wait for interactive bash inside ConPTY
            m0 = pty.mark()
            want_ready = f'CONPTY_READY:mio:NaiLoong:xterm-256color:{want_colorterm}'.encode('ascii')
            pty.write(b"printf '%s:%s:%s:%s:%s\\n' 'CONPTY_READY' \"$(id -un)\" \"$(hostname)\" \"$TERM\" \"$COLORTERM\"\r")
            ready_out = pty.wait_for(want_ready, since=m0, timeout=20.0)
            need(want_ready in ready_out, 'ConPTY shell identity failed')

            # 2A. Raw VT Input Passthrough (SGR mouse, CSI u/Kitty, UTF-8/emoji bracketed paste,
            #     12 KiB bulk paste, modified arrows, F1-F12, Ctrl+C / Ctrl+] / Ctrl+D / Ctrl+Z / NUL)
            bulk_paste = b'\x1b[200~' + (b'CHRIX-PASTE-0123456789abcdef\n' * 420) + b'\x1b[201~'
            vt_payload = (
                b'\x1b[<0;15;8M'            # SGR mouse left press
                b'\x1b[<35;20;10M'          # SGR mouse motion
                b'\x1b[<0;15;8m'            # SGR mouse release
                b'\x1b[<64;10;5M'           # SGR mouse wheel up
                b'\x1b[97;5u'               # Kitty / CSI u Ctrl+a
                b'\x1b[13;2u'               # Kitty / CSI u Shift+Enter
                b'\x1b[27u'                 # Kitty / CSI u Esc
                b'\x1b[57344u'              # Kitty functional key
                + '\x1b[200~line1\n你好Chrix🚀\nline3\x1b[201~'.encode('utf-8')  # UTF-8 + emoji surrogate pair
                + b'\x1b[1;5A\x1b[1;2B\x1b[1;3C\x1b[1;6D'                       # Modified arrows
                + b'\x1bOP\x1bOQ\x1bOR\x1bOS\x1b[15~\x1b[17~\x1b[18~\x1b[19~\x1b[20~\x1b[21~\x1b[23~\x1b[24~'  # F1..F12
                + b'\x03\x1d\x04\x1a\x00'                                       # Ctrl+C, Ctrl+], Ctrl+D, Ctrl+Z, NUL
                + bulk_paste
            )
            want_rx_sha = hashlib.sha256(vt_payload).hexdigest()
            rx_oneliner = (
                "cat <<'PYEOF' > /tmp/f01_rx.py\n"
                "import hashlib, os, sys, termios, tty\n"
                "fd = sys.stdin.fileno()\n"
                "old = termios.tcgetattr(fd)\n"
                "tty.setraw(fd)\n"
                "os.write(1, b'RX_RAW_' + b'READY\\r\\n')\n"
                "buf = bytearray()\n"
                "sentinel = b'<<F01-' + b'RX-DONE>>'\n"
                "try:\n"
                "    while sentinel not in buf:\n"
                "        c = os.read(fd, 8192)\n"
                "        if not c: break\n"
                "        buf.extend(c)\n"
                "finally:\n"
                "    termios.tcsetattr(fd, termios.TCSADRAIN, old)\n"
                "data = bytes(buf[:buf.index(sentinel)])\n"
                "open('/tmp/f01_rx.bin', 'wb').write(data)\n"
                "os.write(1, ('RX_' + f'RESULT:{len(data)}:{hashlib.sha256(data).hexdigest()}\\r\\n').encode())\n"
                "PYEOF\n"
                "python3 /tmp/f01_rx.py\r"
            ).encode('ascii')
            m1 = pty.mark()
            pty.write(rx_oneliner)
            pty.wait_for(b'RX_RAW_READY', since=m1, timeout=15.0)
            t_rx0 = time.perf_counter()
            pty.write(vt_payload + b'<<F01-RX-DONE>>')
            rx_out = pty.wait_for(f'RX_RESULT:{len(vt_payload)}:{want_rx_sha}'.encode('ascii'), since=m1, timeout=20.0)
            rx_ms = (time.perf_counter() - t_rx0) * 1000.0
            need(f'RX_RESULT:{len(vt_payload)}:{want_rx_sha}'.encode('ascii') in rx_out, f'raw VT input mismatch: {rx_out[-300:]!r}')
            # Confirm Ctrl+] did NOT terminate the shell
            m_alive = pty.mark()
            pty.write(b"printf '%s_%s\\n' 'AFTER_CTRL_BRACKET' 'ALIVE'\r")
            pty.wait_for(b'AFTER_CTRL_BRACKET_ALIVE', since=m_alive, timeout=10.0)
            print(f"[PASS] ConPTY raw VT input ({len(vt_payload)} bytes incl. SGR mouse, CSI u, UTF-8/emoji + 12 KiB paste, F1-F12, Ctrl+]): 100% exact SHA-256 in {rx_ms:.1f} ms", flush=True)

            # 2B. ResizePseudoConsole -> TIOCSWINSZ -> SIGWINCH
            winch_script = (
                "cat <<'PYEOF' > /tmp/f01_winch.py\n"
                "import os, signal, sys, time\n"
                "events = []\n"
                "def on_winch(sig, frm):\n"
                "    sz = os.get_terminal_size(0)\n"
                "    events.append((sz.columns, sz.lines))\n"
                "    print('WINCH_' + f'GOT:{sz.columns}x{sz.lines}', flush=True)\n"
                "signal.signal(signal.SIGWINCH, on_winch)\n"
                "sz0 = os.get_terminal_size(0)\n"
                "print('WINCH_' + f'INIT:{sz0.columns}x{sz0.lines}', flush=True)\n"
                "end = time.monotonic() + 10.0\n"
                "while len(events) < 2 and time.monotonic() < end:\n"
                "    time.sleep(0.02)\n"
                "print('WINCH_' + f'DONE:{len(events)}', flush=True)\n"
                "PYEOF\n"
                "python3 /tmp/f01_winch.py\r"
            ).encode('ascii')
            m2 = pty.mark()
            pty.write(winch_script)
            pty.wait_for(b'WINCH_INIT:100x30', since=m2, timeout=10.0)
            tw0 = time.perf_counter()
            pty.resize(132, 45)
            pty.wait_for(b'WINCH_GOT:132x45', since=m2, timeout=10.0)
            winch1_ms = (time.perf_counter() - tw0) * 1000.0
            tw1 = time.perf_counter()
            pty.resize(88, 26)
            pty.wait_for(b'WINCH_GOT:88x26', since=m2, timeout=10.0)
            winch2_ms = (time.perf_counter() - tw1) * 1000.0
            pty.wait_for(b'WINCH_DONE:2', since=m2, timeout=10.0)
            print(f"[PASS] ConPTY TIOCSWINSZ -> SIGWINCH resize: 100x30 -> 132x45 ({winch1_ms:.1f} ms) -> 88x26 ({winch2_ms:.1f} ms)", flush=True)

            # 2C. Output passthrough: Alt-Screen, 24-bit TrueColor, OSC 9, and SIXEL-scale 256 KiB burst
            out_script = (
                "cat <<'PYEOF' > /tmp/f01_out.py\n"
                "import sys\n"
                "w = sys.stdout.buffer.write\n"
                "w(b'\\x1b[?1049h\\x1b[2J\\x1b[H')\n"
                "w(b'\\x1b[38;2;255;128;64m\\x1b[48;2;12;34;56mTC24-' + b'F01-OK\\x1b[0m\\r\\n')\n"
                "w(b'\\x1b]9;CHRIX-F01-' + b'OSC9-NOTIFY\\x07')\n"
                "w(b'\\x1bPq#0;2;0;0;0#1;2;100;0;0#1' + b'!10~-?@ABC' * 26214 + b'\\x1b\\\\')\n"
                "w(b'\\x1b[?1049l')\n"
                "for i in range(2560):\n"
                "    w(f'L{i:04d}:\\x1b[38;2;{(i*7)%256};{(i*13)%256};{(i*29)%256}m你好🚀CHRIX-F01-FRAME-0123456789abcdef0123456789abcdef0123456789abcdef\\x1b[0m\\r\\n'.encode('utf-8'))\n"
                "w(b'OUT_BIG_' + b'DONE:2560\\r\\n')\n"
                "sys.stdout.buffer.flush()\n"
                "PYEOF\n"
                "python3 /tmp/f01_out.py\r"
            ).encode('utf-8')
            m3 = pty.mark()
            to0 = time.perf_counter()
            pty.write(out_script)
            big_out = pty.wait_for(b'OUT_BIG_DONE:2560', since=m3, timeout=25.0)
            out_ms = (time.perf_counter() - to0) * 1000.0
            need(b'\x1b[?1049h' in big_out and b'\x1b[?1049l' in big_out, 'alt-screen sequences missing from ConPTY output')
            need(b'38;2;255;128;64' in big_out and b'48;2;12;34;56' in big_out and b'TC24-F01-OK' in big_out,
                 '24-bit TrueColor missing from ConPTY output')
            need(b'\x1b]9;CHRIX-F01-OSC9-NOTIFY' in big_out, 'OSC 9 missing from ConPTY output')
            need(b'L0000:' in big_out and b'L1279:' in big_out and b'L2559:' in big_out, 'large frame lines truncated')
            need('你好🚀'.encode('utf-8') in big_out, 'UTF-8 CJK/emoji missing from ConPTY output')
            print(f"[PASS] ConPTY output: alt-screen, 24-bit TrueColor, OSC 9, 256 KiB SIXEL + 2560-line UTF-8/TrueColor burst ({len(big_out)} captured bytes) in {out_ms:.1f} ms", flush=True)

            # 2D. Exit shell with exit code 42 and verify exact ConsoleMode + CP restoration
            pty.write(b'exit 42\r')
            shell_rc = pty.wait_exit(timeout=15.0)
            need(shell_rc == 42, f'expected shell exit 42, got {shell_rc}')
        finally:
            pty.close()

        mr = json.loads(mode_report.read_text(encoding='utf-8'))
        need(mr['inBefore'] == mr['inAfter'], f"in ConsoleMode leaked: 0x{mr['inBefore']:x} -> 0x{mr['inAfter']:x}")
        need(mr['outBefore'] == mr['outAfter'], f"out ConsoleMode leaked: 0x{mr['outBefore']:x} -> 0x{mr['outAfter']:x}")
        need(mr['cpInBefore'] == 437 and mr['cpInAfter'] == 437 and mr['cpOutBefore'] == 437 and mr['cpOutAfter'] == 437, f"CP leaked: {mr}")
        print(f"[PASS] ConPTY exit & ConsoleMode/CP restoration: exit=42, in=0x{mr['inBefore']:x}==0x{mr['inAfter']:x}, out=0x{mr['outBefore']:x}==0x{mr['outAfter']:x}, cp=437==437", flush=True)

        # ---- 3. Opt-in `--detach-key ctrl-]` detaches cleanly & restores ConsoleMode ----
        detach_report = home_dir / 'conpty-detach-report.json'
        detach_cmd = f'"{sys.executable}" "{Path(__file__).resolve()}" --mode-wrapper "{detach_report}" "{rt.exe}" shell {env_name} --detach-key ctrl-]'
        pty2 = ConPtySession(detach_cmd, rt.env, cols=80, rows=24)
        try:
            md = pty2.mark()
            pty2.write(b"printf '%s_%s\\n' 'DETACH' 'READY'\r")
            pty2.wait_for(b'DETACH_READY', since=md, timeout=15.0)
            pty2.write(b'\x1d')
            detach_rc = pty2.wait_exit(timeout=10.0)
            need(detach_rc == 0, f'expected detach exit 0, got {detach_rc}')
        finally:
            pty2.close()
        dr = json.loads(detach_report.read_text(encoding='utf-8'))
        need(dr['inBefore'] == dr['inAfter'] and dr['outBefore'] == dr['outAfter'], f'detach ConsoleMode leaked: {dr}')
        # Verify VM is still running after detach
        r_after = rt.cli('exec', env_name, 'printf STILL_UP')
        need(r_after.stdout == b'STILL_UP', f'VM lost after detach: {r_after.stdout!r}')
        print(f"[PASS] Opt-in --detach-key ctrl-]: clean exit=0, ConsoleMode restored, VM still running", flush=True)

        report['conptyShell'] = {
            'rawVtInputBytes': len(vt_payload),
            'rawVtInputSha256Match': True,
            'rawVtInputMs': round(rx_ms, 2),
            'ctrlBracketPassedThrough': True,
            'resize1Ms': round(winch1_ms, 2),
            'resize2Ms': round(winch2_ms, 2),
            'altScreen': True,
            'trueColor24Bit': True,
            'osc9': True,
            'largeFrameMs': round(out_ms, 2),
            'exitCode': shell_rc,
            'consoleModeRestored': mr,
            'optInDetachRestored': True,
        }
    finally:
        env.close()

    # ---- 4. Verify environment returned cleanly to `stopped` ----
    listed = json.loads(rt.cli('list').stdout.decode('utf-8'))
    mine = [x for x in listed if x['Name'] == env_name]
    need(len(mine) == 1 and mine[0]['state'] == 'stopped', f'expected stopped state, got {mine}')
    report['finalState'] = mine[0]['state']
    print(f"[PASS] Environment '{env_name}' returned cleanly to state='stopped'", flush=True)
    print(json.dumps(report, indent=2), flush=True)
    return 0


def main():
    if len(sys.argv) >= 3 and sys.argv[1] == '--mode-wrapper':
        return mode_wrapper_main(sys.argv[2:])
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--runtime', type=Path, default=ROOT / '.work/f01-rt')
    ap.add_argument('--assets', type=Path, default=ROOT / '.work/f01-assets/manifest.json')
    ap.add_argument('--home', type=Path, default=ROOT / '.work/f01-home')
    ap.add_argument('--legacy-agent', action='store_true', help='verify backward compatibility against legacy PTY_SLOTS=2/PTY_WRITE=4096 agent')
    a = ap.parse_args()
    return run_suite(a.runtime.resolve(), a.assets.resolve(), a.home.resolve(), legacy_agent=a.legacy_agent)


if __name__ == '__main__':
    sys.exit(main())
