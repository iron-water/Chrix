#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""G6 stream acceptance: attach disconnect survival, /events and image progress framing, stock CLI smoke.

Runs one private isolated daemon (a prepared bundle + single fixture) on a dedicated
pipe and work directory; the system Docker context, host daemon and host network are
never used.  Checks:

  * attach: an upgraded ``POST /containers/{id}/attach`` streams muxed stdio frames;
    an abrupt client disconnect (raw pipe close, and stock ``docker attach`` killed
    mid-stream) must leave the workload running, exec-able and still writing logs;
  * events: ``GET /events`` delivers chunked NDJSON frames for a since/until history
    replay with filters (and rejects unknown filters / malformed JSON), and a live
    subscription receives create/start/die/destroy for actions performed meanwhile;
  * image progress: ``POST /images/load`` returns well-formed chunked NDJSON
    progress frames and the stock ``docker load`` prints them;
  * the stock Docker CLI smoke (network-none busybox create/start/wait/logs + exec)
    still passes on the same daemon.

Exit codes: 0 pass, 1 failed check, 2 missing input or usage error, 77 blocked
(isolated endpoint not ready or not the isolated backend).
"""
import argparse
import ctypes
from ctypes import wintypes
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import threading
import time
import urllib.parse
import uuid

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import run as g6  # pinned G6 runner: inputs, stock CLI/HTTP clients, fixture and daemon lifecycle


def log(message):
    print(f'[g6-stream] {message}', flush=True)


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def write_json(path, value):
    path = Path(path)
    tmp = path.with_suffix(path.suffix + '.part')
    tmp.write_text(json.dumps(value, indent=2, sort_keys=True) + '\n', encoding='utf-8')
    tmp.replace(path)


# --------------------------------------------------------------------------- raw pipe client

class AbruptPipe:
    """Named-pipe client with a reader thread so the test can disconnect at any byte."""

    def __init__(self, endpoint):
        require(endpoint.startswith('npipe:////./pipe/'), 'expected an explicit local npipe endpoint')
        path = '\\\\.\\pipe\\' + endpoint[len('npipe:////./pipe/'):]
        kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
        kernel32.CreateFileW.restype = wintypes.HANDLE
        kernel32.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
                                         wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
        kernel32.ReadFile.argtypes = [wintypes.HANDLE, wintypes.LPVOID, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), wintypes.LPVOID]
        kernel32.WriteFile.argtypes = [wintypes.HANDLE, wintypes.LPCVOID, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), wintypes.LPVOID]
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CancelIoEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
        self.kernel32, self.path = kernel32, path
        handle = kernel32.CreateFileW(path, 0xC0000000, 0, None, 3, 0, None)
        if handle in (None, 0, wintypes.HANDLE(-1).value):
            raise OSError(ctypes.get_last_error(), f'cannot open {path}')
        self.handle = handle
        self.lock = threading.Lock()
        self.cond = threading.Condition(self.lock)
        self.raw = bytearray()
        self.eof = False
        self.reader = None

    def request(self, method, path, headers=None, body=b''):
        lines = [f'{method} {path} HTTP/1.1', 'Host: docker', f'Content-Length: {len(body)}']
        for key, value in (headers or {}).items():
            lines.append(f'{key}: {value}')
        self.write(('\r\n'.join(lines) + '\r\n\r\n').encode('ascii') + body)

    def write(self, payload):
        sent = 0
        while sent < len(payload):
            chunk = payload[sent:sent + 65536]
            block = ctypes.create_string_buffer(chunk, len(chunk))
            written = wintypes.DWORD()
            if not self.kernel32.WriteFile(self.handle, block, len(chunk), ctypes.byref(written), None):
                raise OSError(ctypes.get_last_error(), 'pipe write failed')
            require(written.value > 0, 'zero-byte pipe write')
            sent += written.value

    def start(self):
        require(self.reader is None, 'reader thread already started')
        self.reader = threading.Thread(target=self._loop, daemon=True, name='g6-stream-pipe')
        self.reader.start()
        return self

    def _loop(self):
        buffer = ctypes.create_string_buffer(1 << 20)
        while True:
            got = wintypes.DWORD()
            ok = self.kernel32.ReadFile(self.handle, buffer, len(buffer), ctypes.byref(got), None)
            error = None if ok else ctypes.get_last_error()
            data = buffer.raw[:got.value] if got.value else b''
            with self.cond:
                if data:
                    self.raw.extend(data)
                if not ok or not data:
                    if error not in (None, 109, 232, 233):  # broken pipe / no data / pipe closing
                        self.eof = True
                    else:
                        self.eof = True
                    self.cond.notify_all()
                    return
                self.cond.notify_all()

    def wait(self, predicate, timeout, what='response'):
        deadline = time.monotonic() + timeout
        with self.cond:
            while True:
                snapshot = bytes(self.raw)
                if predicate(snapshot, self.eof):
                    return snapshot
                if self.eof:
                    raise RuntimeError(f'pipe closed while waiting for {what} ({len(snapshot)} bytes received)')
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError(f'timed out after {timeout}s waiting for {what} ({len(snapshot)} bytes received)')
                self.cond.wait(min(remaining, 0.2))

    def close(self):
        """Abrupt disconnect: cancel pending reads and close the handle without any protocol goodbye."""
        handle, self.handle = self.handle, None
        if handle is not None:
            try:
                self.kernel32.CancelIoEx(handle, None)
            except OSError:
                pass
            self.kernel32.CloseHandle(handle)
        with self.cond:
            self.eof = True
            self.cond.notify_all()


def parse_response_head(raw):
    index = raw.find(b'\r\n\r\n')
    if index < 0:
        return None
    lines = raw[:index].split(b'\r\n')
    fields = lines[0].split()
    require(len(fields) >= 2 and fields[0].startswith(b'HTTP/1.'), f'invalid HTTP response line {lines[0][:80]!r}')
    headers = {}
    for line in lines[1:]:
        name, _, value = line.partition(b':')
        headers[name.decode('latin1').strip().lower()] = value.decode('latin1').strip()
    return int(fields[1]), headers, index + 4


def decode_chunked(body):
    """Decode complete HTTP chunks; returns (decoded, done).  Incremental and repeatable."""
    out = bytearray()
    offset = 0
    while True:
        line = body.find(b'\r\n', offset)
        if line < 0:
            return bytes(out), False
        size_text = body[offset:line].split(b';', 1)[0].strip()
        try:
            size = int(size_text, 16)
        except ValueError as error:
            raise RuntimeError(f'invalid chunk size line {body[offset:line][:40]!r}') from error
        if size == 0:
            tail = body[line + 2:]
            return bytes(out), tail.startswith(b'\r\n') or b'\r\n' in tail
        start = line + 2
        if len(body) < start + size + 2:
            return bytes(out), False
        require(body[start + size:start + size + 2] == b'\r\n', 'chunk terminator missing')
        out.extend(body[start:start + size])
        offset = start + size + 2


class Reply:
    """One HTTP response over an isolated pipe, decoded incrementally (chunked, sized or raw)."""

    def __init__(self, endpoint, method=None, path=None, headers=None, body=b''):
        self.pipe = AbruptPipe(endpoint)
        if method is not None:
            self.pipe.request(method, path, headers, body)
        self.pipe.start()
        self.status = None
        self.headers = {}
        self.body_offset = None

    def _parse_head(self, raw, eof):
        if self.status is None:
            parsed = parse_response_head(raw)
            if parsed is not None:
                self.status, self.headers, self.body_offset = parsed
        return self.status is not None

    def wait_head(self, timeout=60):
        self.pipe.wait(self._parse_head, timeout, 'response head')
        return self

    def view(self, raw):
        """(decoded body bytes, done) for a raw snapshot.  Raw upgraded streams are never 'done'."""
        if self.body_offset is None:
            return b'', False
        body = raw[self.body_offset:]
        if self.headers.get('transfer-encoding', '').lower() == 'chunked':
            return decode_chunked(body)
        length = self.headers.get('content-length')
        if length is not None and length.isdigit():
            size = int(length)
            return body[:size], len(body) >= size
        return body, False

    def wait_body(self, predicate, timeout, what='response body'):
        box = {}

        def check(raw, eof):
            decoded, done = self.view(raw)
            if predicate(decoded, done):
                box['decoded'] = decoded
                return True
            if done:
                raise RuntimeError(f'{what}: body ended before the expected frames ({len(decoded)} bytes)')
            return False

        self.pipe.wait(check, timeout, what)
        return box['decoded']

    def wait_done(self, timeout, what='response body'):
        return self.wait_body(lambda decoded, done: done, timeout, what)

    def close(self):
        self.pipe.close()


# --------------------------------------------------------------------------- decoding helpers

def json_lines(body):
    """Decode a completed NDJSON body (every line must be a JSON object)."""
    require(body.endswith(b'\n'), 'NDJSON body is not newline terminated')
    values = []
    for line in body.split(b'\n')[:-1]:
        if not line.strip():
            continue
        try:
            values.append(json.loads(line))
        except json.JSONDecodeError as error:
            raise RuntimeError(f'NDJSON frame is not JSON: {line[:120]!r}') from error
    return values


def complete_json_lines(decoded):
    """Decode only newline-terminated lines of a still-streaming NDJSON body."""
    lines = decoded.split(b'\n')
    values = []
    for line in lines[:-1]:
        if not line.strip():
            continue
        try:
            values.append(json.loads(line))
        except json.JSONDecodeError as error:
            raise RuntimeError(f'live NDJSON frame is not JSON: {line[:120]!r}') from error
    return values


def filters_query(filters):
    return urllib.parse.quote(json.dumps(filters, separators=(',', ':')), safe='')


def mux_channel(raw, channel):
    """Concatenate payloads of one Docker multiplexed stdio channel (1 stdout, 2 stderr)."""
    out = bytearray()
    offset = 0
    while len(raw) - offset >= 8:
        kind = raw[offset]
        size = int.from_bytes(raw[offset + 4:offset + 8], 'big')
        if len(raw) - offset - 8 < size:
            break
        if kind == channel:
            out.extend(raw[offset + 8:offset + 8 + size])
        offset += 8 + size
    return bytes(out)


def mux_stdout(raw):
    """Concatenate stdout (channel 1) payloads of Docker multiplexed stdio frames."""
    return mux_channel(raw, 1)


def marker_lines(data):
    return [line for line in data.split(b'\n') if line.startswith(b'G6-ATTACH-OK-')]


def wait_file_text(path, needle, timeout):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            data = Path(path).read_bytes()
        except OSError:
            data = b''
        if needle in data:
            return data
        time.sleep(0.4)
    raise TimeoutError(f'{path} never contained {needle!r}')


def inspect_state(docker, cid):
    result = docker.run(['inspect', '--format', '{{json .State}}', cid], timeout=60)
    require(result.returncode == 0, f'inspect {cid} failed: {result.stderr.strip()[-300:]}')
    return json.loads(result.stdout)


# --------------------------------------------------------------------------- parts

def part_images(docker, endpoint, assets, work, receipt, timeout):
    pin = g6.IMAGES['busybox']
    archive = assets / 'images' / 'busybox-amd64.oci.tar'
    payload = archive.read_bytes()
    require(payload, f'empty archive {archive}')
    reply = Reply(endpoint, 'POST', '/images/load', {'Connection': 'close'}, payload)
    reply.wait_head(60)
    require(reply.status == 200, f'POST /images/load returned {reply.status}')
    require(reply.headers.get('content-type') == 'application/json',
            f'image progress content type {reply.headers.get("content-type")!r}')
    require(reply.headers.get('transfer-encoding', '').lower() == 'chunked', 'image progress is not chunked')
    body = reply.wait_done(timeout, '/images/load progress frames')
    reply.close()
    frames = json_lines(body)
    require(len(frames) == 2, f'expected 2 image progress frames, got {len(frames)}: {frames[:4]}')
    require(frames[0].get('status') == 'Processing in Chrix isolated mode', f'first progress frame {frames[0]}')
    stream = frames[1].get('stream')
    require(isinstance(stream, str) and stream.startswith('Loaded image: ') and stream.endswith('\n'),
            f'second progress frame {frames[1]}')
    require('docker.io/library/busybox:1.38.0' in stream, f'loaded image name missing: {stream!r}')
    (work / 'evidence' / 'image-load-frames.ndjson').write_bytes(body)

    loaded = docker.run(['load', '--input', str(archive)], timeout=timeout)
    require(loaded.returncode == 0, f'docker load failed: {loaded.stderr.strip()[-400:]}')
    require('Processing in Chrix isolated mode' in loaded.stdout and 'Loaded image: docker.io/library/busybox:1.38.0' in loaded.stdout,
            f'docker load did not print the progress frames: {loaded.stdout[-300:]!r}')
    reference = f"docker.io/{pin['repository']}@{pin['manifestDigest']}"
    inspect = docker.run(['image', 'inspect', reference, '--format', '{{json .}}'], timeout=60)
    require(inspect.returncode == 0, f'image inspect failed: {inspect.stderr.strip()[-300:]}')
    doc = json.loads(inspect.stdout)
    require(doc.get('Id') == pin['configDigest'], f'busybox image id differs: {doc.get("Id")}')
    require(doc.get('Os') == 'linux' and doc.get('Architecture') == 'amd64', 'busybox platform mismatch')
    display = pin['repository'].removeprefix('library/') + '@' + pin['manifestDigest']
    require(display in (doc.get('RepoDigests') or []), f'RepoDigests missing {display}')

    receipt['imageProgress'] = {
        'request': 'POST /images/load', 'archive': str(archive), 'archiveSha256': g6.sha256(archive), 'bytes': len(payload),
        'transferEncoding': reply.headers.get('transfer-encoding'), 'contentType': reply.headers.get('content-type'),
        'frames': frames, 'cliLoadStdout': loaded.stdout.strip(),
    }
    receipt['busybox'] = {'manifestDigest': pin['manifestDigest'], 'configDigest': pin['configDigest'], 'inspectId': doc.get('Id')}
    log('images: chunked /images/load progress frames and stock docker load verified')


def part_smoke(docker, work, receipt, timeout):
    g6.run_smoke(docker, work, receipt)
    smoke = receipt.get('smoke') or {}
    require(smoke.get('exitCode') == 37 and smoke.get('stdout') == 'G6-NETNONE-OK', f'network-none smoke mismatch: {smoke}')
    exec_doc = smoke.get('exec') or {}
    require(exec_doc.get('exitCode') == 7 and exec_doc.get('stdout') == 'G6-EXEC-OK' and exec_doc.get('stderr') == 'G6-EXEC-ERR',
            f'exec smoke mismatch: {exec_doc}')
    log('smoke: stock Docker CLI network-none create/start/wait/logs and exec verified')


def validate_event(event, cid, name):
    require(event.get('Type') == 'container', f'event type {event.get("Type")!r}')
    require(isinstance(event.get('Action'), str) and event['Action'], f'event action {event}')
    actor = event.get('Actor') or {}
    require(actor.get('ID') == cid, f'event actor {actor.get("ID")!r} != {cid}')
    attributes = actor.get('Attributes') or {}
    require(attributes.get('name') == name, f'event actor name {attributes.get("name")!r} != {name}')
    require('image' in attributes, f'event actor lacks image attribute: {attributes}')
    seconds, nanos = event.get('time'), event.get('timeNano')
    require(isinstance(seconds, int) and isinstance(nanos, int) and nanos > 0, f'event time fields {event}')
    require(seconds == nanos // 1_000_000_000, f'event time/timeNano mismatch: {seconds} vs {nanos}')
    require(event.get('scope') == 'local', f'event scope {event.get("scope")!r}')


def part_events(docker, endpoint, work, receipt, timeout):
    http = g6.DockerHttp(endpoint)
    since = time.time() - 2.0
    name = 'g6-events-' + uuid.uuid4().hex[:8]
    created = docker.run(['create', '--pull=never', '--network', 'none', '--name', name, 'busybox:1.38.0',
                          'sh', '-c', 'echo G6-EVENTS-OK'], timeout=timeout)
    require(created.returncode == 0, f'events create failed: {created.stderr.strip()[-400:]}')
    cid = created.stdout.strip().splitlines()[-1]
    try:
        started = docker.run(['start', cid], timeout=timeout)
        require(started.returncode == 0, f'events start failed: {started.stderr.strip()[-400:]}')
        waited = docker.run(['wait', cid], timeout=180)
        require(waited.returncode == 0 and waited.stdout.strip() == '0',
                f'events wait failed: {waited.returncode} {waited.stdout.strip()!r}')
        logs = docker.run(['logs', cid], timeout=60)
        require(logs.returncode == 0 and logs.stdout.strip() == 'G6-EVENTS-OK', f'events logs mismatch: {logs.stdout.strip()!r}')
    finally:
        removed = docker.run(['rm', '-f', cid], timeout=120)
    require(removed.returncode == 0, f'events rm failed: {removed.stderr.strip()[-300:]}')

    until = time.time() + 0.3
    filters = {'type': ['container'], 'event': ['create', 'start', 'die', 'destroy']}
    query = urllib.parse.urlencode({'since': f'{since:.3f}', 'until': f'{until:.3f}',
                                    'filters': json.dumps(filters, separators=(',', ':'))})
    reply = Reply(endpoint, 'GET', '/events?' + query, {'Connection': 'close'})
    reply.wait_head(60)
    require(reply.status == 200, f'GET /events returned {reply.status}')
    require(reply.headers.get('content-type') == 'application/json', f'events content type {reply.headers.get("content-type")!r}')
    require(reply.headers.get('transfer-encoding', '').lower() == 'chunked', 'events body is not chunked')
    body = reply.wait_done(timeout, '/events since/until replay')
    reply.close()
    events = json_lines(body)
    actions = [event.get('Action') for event in events]
    require(actions == ['create', 'start', 'die', 'destroy'], f'events replay actions {actions}')
    for event in events:
        validate_event(event, cid, name)
    (work / 'evidence' / 'events-replay.ndjson').write_bytes(body)

    # The same replay narrowed by the event filter must not include die/destroy.
    query = urllib.parse.urlencode({'since': f'{since:.3f}', 'until': f'{time.time() + 0.25:.3f}',
                                    'filters': json.dumps({'type': ['container'], 'event': ['start']}, separators=(',', ':'))})
    reply = Reply(endpoint, 'GET', '/events?' + query, {'Connection': 'close'})
    reply.wait_head(60)
    require(reply.status == 200, f'filtered /events returned {reply.status}')
    filtered = json_lines(reply.wait_done(timeout, 'filtered /events replay'))
    reply.close()
    require([event.get('Action') for event in filtered] == ['start'], f'filtered events {[event.get("Action") for event in filtered]}')

    # Unknown filter key -> 501 Unsupported; malformed filter JSON -> 400 Bad.
    status, _, raw = http.request('GET', '/events?filters=' + filters_query({'bogus': ['x']}))
    require(status == 501, f'unknown event filter returned {status}: {raw[:200]!r}')
    status, _, raw = http.request('GET', '/events?filters=' + urllib.parse.quote('{not json', safe=''))
    require(status == 400, f'malformed event filter returned {status}: {raw[:200]!r}')

    # Live subscription: events arrive progressively while actions run on another connection.
    live = Reply(endpoint, 'GET', '/events?filters=' + filters_query({'type': ['container']}))
    live.wait_head(30)
    require(live.status == 200, f'live /events returned {live.status}')
    require(live.headers.get('transfer-encoding', '').lower() == 'chunked', 'live events body is not chunked')

    def wait_action(cid_wanted, action, timeout):
        def check(raw, eof):
            decoded, done = live.view(raw)
            events = complete_json_lines(decoded)
            return any(e.get('Action') == action and (e.get('Actor') or {}).get('ID') == cid_wanted for e in events)
        live.pipe.wait(check, timeout, f'live event {action}')

    live_name = 'g6-live-' + uuid.uuid4().hex[:8]
    created = docker.run(['create', '--pull=never', '--network', 'none', '--name', live_name, 'busybox:1.38.0',
                          'sh', '-c', 'echo G6-LIVE-OK'], timeout=timeout)
    require(created.returncode == 0, f'live create failed: {created.stderr.strip()[-400:]}')
    live_cid = created.stdout.strip().splitlines()[-1]
    wait_action(live_cid, 'create', timeout)
    started = docker.run(['start', live_cid], timeout=timeout)
    require(started.returncode == 0, f'live start failed: {started.stderr.strip()[-400:]}')
    wait_action(live_cid, 'start', timeout)
    waited = docker.run(['wait', live_cid], timeout=180)
    require(waited.returncode == 0 and waited.stdout.strip() == '0', f'live wait failed: {waited.returncode}')
    wait_action(live_cid, 'die', timeout)
    removed = docker.run(['rm', '-f', live_cid], timeout=120)
    require(removed.returncode == 0, f'live rm failed: {removed.stderr.strip()[-300:]}')
    wait_action(live_cid, 'destroy', timeout)

    raw = live.pipe.raw[:]  # snapshot while the subscription is still open over one connection
    decoded, done = live.view(bytes(raw))
    require(not done, 'live events stream ended before the client disconnected')
    live_events = complete_json_lines(decoded)
    live_actions = [e.get('Action') for e in live_events if (e.get('Actor') or {}).get('ID') == live_cid]
    require(live_actions == ['create', 'start', 'die', 'destroy'], f'live events actions {live_actions}')
    for event in live_events:
        require(event.get('Type') == 'container', f'live event type {event.get("Type")!r}')
        require((event.get('Actor') or {}).get('ID') == live_cid, f'unexpected live event actor {event}')
    live.close()
    (work / 'evidence' / 'events-live.ndjson').write_bytes(decoded)

    receipt['events'] = {
        'replay': {'since': since, 'until': until, 'transferEncoding': 'chunked', 'contentType': 'application/json',
                   'actions': actions, 'count': len(events)},
        'filtered': [event.get('Action') for event in filtered],
        'rejections': {'unknownFilter': 501, 'malformedFilter': 400},
        'live': {'containerId': live_cid, 'actions': live_actions, 'count': len(live_events)},
    }
    log('events: chunked replay, filters, rejections and live subscription framed frames verified')


def marker_index(line):
    suffix = line.rsplit(b'-', 1)[-1]
    return int(suffix) if suffix.isdigit() else None


def last_marker_index(decoded):
    lines = marker_lines(mux_stdout(decoded))
    return marker_index(lines[-1]) if lines else None


def part_attach(docker, endpoint, work, receipt, timeout):
    name = 'g6-attach-' + uuid.uuid4().hex[:8]
    script = 'i=0; while [ $i -lt 90 ]; do echo G6-ATTACH-OK-$i; sleep 1; i=$((i+1)); done'
    created = docker.run(['create', '--pull=never', '--network', 'none', '-i', '--name', name, 'busybox:1.38.0',
                          'sh', '-c', script], timeout=timeout)
    require(created.returncode == 0, f'attach create failed: {created.stderr.strip()[-400:]}')
    cid = created.stdout.strip().splitlines()[-1]
    problems = []
    record = {'containerId': cid, 'script': script}
    receipt['attach'] = record
    try:
        started = docker.run(['start', cid], timeout=timeout)
        require(started.returncode == 0, f'attach start failed: {started.stderr.strip()[-400:]}')
        time.sleep(3.0)  # let the workload emit history before attaching

        # 1) raw upgraded attach stream: live frames, history policy, abrupt disconnect keeps workload
        reply = Reply(endpoint, 'POST', f'/containers/{cid}/attach?stream=1&stdout=1&stderr=1',
                      {'Connection': 'Upgrade', 'Upgrade': 'tcp'})
        reply.wait_head(60)
        require(reply.status == 101, f'attach upgrade returned {reply.status}')
        require(reply.headers.get('connection', '').lower() == 'upgrade' and reply.headers.get('upgrade', '').lower() == 'tcp',
                f'attach upgrade headers {reply.headers}')
        require(reply.headers.get('content-type') == 'application/vnd.docker.multiplexed-stream',
                f'attach content type {reply.headers.get("content-type")!r}')
        try:
            body = reply.wait_body(lambda decoded, done: len(marker_lines(mux_stdout(decoded))) >= 1, timeout,
                                   'attach muxed stdout frames')
        except Exception as error:
            raw = bytes(reply.pipe.raw)
            (work / 'evidence' / 'attach-fail.bin').write_bytes(raw)
            reply.close()
            body, _ = reply.view(raw)
            guest = mux_channel(body, 2).decode('utf-8', 'replace').strip()
            record['failure'] = {'status': reply.status, 'headers': reply.headers,
                                 'guestStderr': guest[:1200], 'rawBytes': len(raw)}
            raise RuntimeError(f'{error}; status={reply.status}; guestStderr={guest[:300]!r}') from error
        first_seen = marker_lines(mux_stdout(body))
        first_index = marker_index(first_seen[0])
        history_replayed = first_index == 0
        # live follow must advance past the last marker already received (history flush has settled)
        time.sleep(1.5)
        settled, _ = reply.view(bytes(reply.pipe.raw))
        settled_lines = marker_lines(mux_stdout(settled))
        settled_last = marker_index(settled_lines[-1]) if settled_lines else None
        live_ok = False
        try:
            body = reply.wait_body(
                lambda decoded, done: (last_marker_index(decoded) is not None and settled_last is not None
                                       and last_marker_index(decoded) > settled_last), 15, 'attach live follow marker')
            live_ok = True
        except Exception as error:
            body = settled
            problems.append(f'raw attach did not deliver a live marker after index {settled_last}: {error}')
        before = marker_lines(mux_stdout(body))
        history_replayed = history_replayed or first_index == 0
        reply.close()  # abrupt disconnect: no HTTP goodbye, no drain
        time.sleep(2.5)
        state = inspect_state(docker, cid)
        if not (state.get('Running') is True and state.get('Status') == 'running'):
            problems.append(f'workload not running after raw attach disconnect: {state}')
        alive = docker.run(['exec', cid, 'sh', '-c', 'echo G6-ALIVE'], timeout=120)
        if not (alive.returncode == 0 and 'G6-ALIVE' in alive.stdout):
            problems.append(f'exec after raw disconnect failed: {alive.returncode} {alive.stdout!r} {alive.stderr!r}')
        logs = docker.run(['logs', cid], timeout=120)
        after = marker_lines(logs.stdout.encode('utf-8')) if logs.returncode == 0 else []
        if logs.returncode != 0 or len(after) <= len(before):
            problems.append(f'workload stopped writing after raw disconnect: before={len(before)} after={len(after)}')
        record['raw'] = {'status': reply.status, 'upgrade': reply.headers.get('upgrade'),
                         'contentType': reply.headers.get('content-type'),
                         'firstMarkerIndex': first_index, 'historyReplayed': history_replayed,
                         'markersInitial': len(first_seen), 'markersSettled': len(settled_lines),
                         'settledLastIndex': settled_last, 'liveFollow': live_ok,
                         'markersBeforeDisconnect': len(before), 'markersAfterDisconnect': len(after),
                         'stateAfterDisconnect': state,
                         'execAfterDisconnect': {'exitCode': alive.returncode, 'stdout': alive.stdout.strip()}}
        if history_replayed:
            problems.append('default attach (no logs=1) replayed pre-attach history: first marker index 0 '
                            f'({len(first_seen)} markers received on first read)')

        # 2) stock Docker client `attach --no-stdin`, killed mid-stream: reading works, workload survives
        attach_log = work / 'evidence' / 'docker-attach-cli.out'
        env = docker.env()
        command = [str(docker.exe), '--host', docker.endpoint, 'attach', '--no-stdin', cid]
        with attach_log.open('wb') as out:
            client = subprocess.Popen(command, cwd=str(docker.cwd), env=env, stdin=subprocess.DEVNULL,
                                      stdout=out, stderr=subprocess.STDOUT, creationflags=g6.CREATE_NEW_PROCESS_GROUP)
        try:
            data = wait_file_text(attach_log, b'G6-ATTACH-OK-', timeout)
            time.sleep(1.5)  # allow at least one more one-second marker through the CLI
            data = attach_log.read_bytes()
            client.kill()
            client.wait(timeout=15)
        finally:
            if client.poll() is None:
                client.kill()
                client.wait(timeout=10)
        cli_markers = marker_lines(data)
        cli_first = marker_index(cli_markers[0]) if cli_markers else None
        before_cli = len(cli_markers)
        time.sleep(2.5)
        state = inspect_state(docker, cid)
        if not (state.get('Running') is True and state.get('Status') == 'running'):
            problems.append(f'workload not running after stock docker attach kill: {state}')
        alive = docker.run(['exec', cid, 'sh', '-c', 'echo G6-ALIVE-2'], timeout=120)
        if not (alive.returncode == 0 and 'G6-ALIVE-2' in alive.stdout):
            problems.append(f'exec after stock attach kill failed: {alive.returncode} {alive.stdout!r} {alive.stderr!r}')
        logs = docker.run(['logs', cid], timeout=120)
        after_cli = len(marker_lines(logs.stdout.encode('utf-8'))) if logs.returncode == 0 else 0
        if logs.returncode != 0 or after_cli <= before_cli:
            problems.append(f'workload stopped writing after stock attach kill: {before_cli} -> {after_cli}')
        record['cli'] = {
            'command': 'docker --host <isolated> attach --no-stdin <cid> (killed mid-stream)',
            'firstMarkerIndex': cli_first, 'historyReplayed': cli_first == 0,
            'markersSeenBeforeKill': before_cli, 'markersAfterKill': after_cli,
            'stateAfterKill': state, 'execAfterKill': {'exitCode': alive.returncode, 'stdout': alive.stdout.strip()},
            'clientExit': client.returncode,
        }
        log('attach: raw pipe and stock docker attach --no-stdin received live frames; disconnect left workload running')
    finally:
        docker.run(['rm', '-f', cid], timeout=120)

    # 3) attach stream end when the container exits (short-lived workload)
    short_name = 'g6-attach-end-' + uuid.uuid4().hex[:6]
    created = docker.run(['create', '--pull=never', '--network', 'none', '--name', short_name, 'busybox:1.38.0',
                          'sh', '-c', 'echo G6-ATTACH-END; sleep 2; echo G6-ATTACH-DONE'], timeout=timeout)
    require(created.returncode == 0, f'attach-end create failed: {created.stderr.strip()[-400:]}')
    short_cid = created.stdout.strip().splitlines()[-1]
    try:
        started = docker.run(['start', short_cid], timeout=timeout)
        require(started.returncode == 0, f'attach-end start failed: {started.stderr.strip()[-400:]}')
        # The first marker predates this subscription. Ask for history here.
        # The long-lived fixture above checks the complementary logs=0 case.
        reply = Reply(endpoint, 'POST', f'/containers/{short_cid}/attach?logs=1&stream=1&stdout=1&stderr=1',
                      {'Connection': 'Upgrade', 'Upgrade': 'tcp'})
        reply.wait_head(60)
        require(reply.status == 101, f'attach-end upgrade returned {reply.status}')
        final_body = reply.wait_body(lambda decoded, done: b'G6-ATTACH-DONE' in mux_stdout(decoded), timeout, 'attach-end marker')
        final_stdout = mux_stdout(final_body)
        require(final_stdout.count(b'G6-ATTACH-END') == final_stdout.count(b'G6-ATTACH-DONE') == 1 and
                final_stdout.index(b'G6-ATTACH-END') < final_stdout.index(b'G6-ATTACH-DONE'), 'attach history missing, duplicated or reordered')
        exited = False
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            state = inspect_state(docker, short_cid)
            if state.get('Status') == 'exited':
                exited = True
                break
            time.sleep(0.5)
        ended = False
        if exited:
            try:
                reply.pipe.wait(lambda raw, eof: eof, 15, 'attach stream EOF after container exit')
                ended = True
            except (RuntimeError, TimeoutError):
                ended = False
        record['exit'] = {'containerId': short_cid, 'containerExited': exited, 'streamEndedAfterExit': ended}
        if not exited:
            problems.append('short-lived workload did not reach exited state within 30s')
        elif not ended:
            problems.append('attach stream did not end within 15s after the container exited '
                            '(upgraded connection stays open; log-follow branch never calls CloseAfterReply)')
        reply.close()
    finally:
        docker.run(['rm', '-f', short_cid], timeout=120)

    if problems:
        raise RuntimeError('; '.join(problems))


# --------------------------------------------------------------------------- lifecycle

def dir_bytes(path):
    total = 0
    if path.is_dir():
        for root, _, files in os.walk(path):
            for name in files:
                try:
                    total += os.path.getsize(os.path.join(root, name))
                except OSError:
                    pass
    elif path.exists():
        try:
            total += path.stat().st_size
        except OSError:
            pass
    return total


def remove_tree(path):
    def onexc(function, target, error):
        try:
            os.chmod(target, 0o700)
            function(target)
        except OSError:
            pass
    shutil.rmtree(path, onexc=onexc)


def cleanup_work(work, receipt):
    keep = {'receipt.json', 'fixture.json', 'daemon.stderr.log', 'daemon.stdout.log', 'evidence'}
    removed = []
    for entry in sorted(work.iterdir()):
        if entry.name in keep:
            continue
        size = dir_bytes(entry)
        try:
            if entry.is_dir():
                remove_tree(entry)
            else:
                entry.unlink(missing_ok=True)
        except OSError:
            pass
        removed.append({'name': entry.name, 'bytes': size})
    receipt['cleanup'] = {'removed': removed, 'freedBytes': sum(item['bytes'] for item in removed),
                          'kept': sorted(p.name for p in work.iterdir())}
    log(f'cleanup: removed {len(removed)} entries ({receipt["cleanup"]["freedBytes"]} bytes); kept {receipt["cleanup"]["kept"]}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--assets', type=Path, required=True, help='prepared g6-tests directory')
    parser.add_argument('--bundle', type=Path, required=True, help='built Chrix bundle directory (chrix.dll + worker)')
    parser.add_argument('--fixture', type=Path, required=True, help='base isolated fixture JSON (e.g. iso-exec/fixture-single.json)')
    parser.add_argument('--work', type=Path, required=True, help='fresh isolated run directory for this acceptance run')
    parser.add_argument('--dotnet', default='dotnet')
    parser.add_argument('--docker-cli', type=Path)
    parser.add_argument('--parts', default='images,smoke,events,attach')
    parser.add_argument('--ready-timeout', type=int, default=420)
    parser.add_argument('--step-timeout', type=int, default=300)
    parser.add_argument('--keep-work', action='store_true', help='keep daemon home/cache after a passing run')
    args = parser.parse_args()
    args.assets = args.assets.resolve()
    args.bundle = args.bundle.resolve()
    args.fixture = args.fixture.resolve()
    args.runtime = (args.bundle / 'worker').resolve()
    work = args.work.resolve()
    docker_exe = (args.docker_cli or (args.assets / 'clients' / 'docker.exe')).resolve()
    try:
        parts = [part.strip() for part in args.parts.split(',') if part.strip()]
        require(all(part in {'images', 'smoke', 'events', 'attach'} for part in parts), f'unknown part in {parts}')
        require((args.bundle / 'chrix.dll').is_file(), f'missing {args.bundle / "chrix.dll"}')
        require(args.runtime.is_dir(), f'missing worker runtime {args.runtime}')
        require(docker_exe.is_file(), f'missing stock Docker CLI {docker_exe}')
        g6.verify_assets(args.assets)
        require(not work.exists() or not any(work.iterdir()), f'work directory must be fresh: {work}')
    except Exception as error:
        print(f'G6 stream acceptance usage error: {error}', file=sys.stderr)
        return 2

    work.mkdir(parents=True, exist_ok=True)
    for name in ('home', 'cache', 'temp', 'docker-config', 'user-home', 'evidence'):
        (work / name).mkdir(exist_ok=True)
    suffix = 'G6' + uuid.uuid4().hex[:10]
    fixture = work / 'fixture.json'
    g6.derive_fixture(args.fixture, fixture, suffix)
    sid = g6.current_sid()
    endpoint = f'npipe:////./pipe/chrix-docker-{sid}-{suffix}'
    pipe_name = 'chrix-g6-' + suffix
    base_env = g6.clean_env()
    daemon_env = dict(base_env)
    daemon_env.update(CHRIX_HOME=str(work / 'home'), CHRIX_RUNTIME=str(args.runtime), CHRIX_NO_WARM_POOL='1',
                      CHRIX_NO_AUTO_DEVDRIVE='1', CHRIX_SHARED_CACHE=str(work / 'cache'),
                      TEMP=str(work / 'temp'), TMP=str(work / 'temp'), DOCKER_CONFIG=str(work / 'docker-config'))
    receipt = {'schema': 2, 'startedAt': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()), 'work': str(work),
               'endpoint': endpoint, 'pipe': pipe_name, 'fixture': str(fixture), 'fixtureSha256': g6.sha256(fixture),
               'bundle': str(args.bundle), 'bundleChrixDllSha256': g6.sha256(args.bundle / 'chrix.dll'),
               'scriptSha256': g6.sha256(Path(__file__)), 'parts': parts}
    daemon = None
    daemon_log = work / 'daemon.stderr.log'
    exit_code = 1
    try:
        with (work / 'daemon.stdout.log').open('wb') as stdout_handle, daemon_log.open('wb') as stderr_handle:
            log(f'starting daemon with pipe {pipe_name}')
            daemon = subprocess.Popen([args.dotnet, str(args.bundle / 'chrix.dll'), 'daemon', '--pipe', pipe_name,
                                       '--docker-isolated', str(fixture)],
                                      cwd=work, env=daemon_env, stdin=subprocess.DEVNULL, stdout=stdout_handle,
                                      stderr=stderr_handle, creationflags=g6.CREATE_NEW_PROCESS_GROUP)
            docker = g6.DockerCli(docker_exe, endpoint, work / 'docker-config', base_env, work)
            try:
                server = g6.wait_endpoint(docker, daemon, daemon_log, args.ready_timeout)
            except RuntimeError as error:
                receipt['result'] = 'BLOCKED'
                receipt['error'] = f'{type(error).__name__}: {error}'
                exit_code = 77
                log(f'blocked: {receipt["error"]}')
            else:
                receipt['server'] = server
                if 'images' in parts:
                    part_images(docker, endpoint, args.assets, work, receipt, args.step_timeout)
                if 'smoke' in parts:
                    part_smoke(docker, work, receipt, args.step_timeout)
                if 'events' in parts:
                    part_events(docker, endpoint, work, receipt, args.step_timeout)
                if 'attach' in parts:
                    part_attach(docker, endpoint, work, receipt, args.step_timeout)
                receipt['daemonAliveAtEnd'] = daemon.poll() is None
                receipt['result'] = 'PASS'
                exit_code = 0
    except Exception as error:
        receipt['result'] = 'FAIL'
        receipt['error'] = f'{type(error).__name__}: {error}'
        try:
            receipt['daemonStderrTail'] = daemon_log.read_text(encoding='utf-8', errors='replace')[-3000:]
        except OSError:
            pass
        log(f'FAILED: {receipt["error"]}')
    finally:
        g6.stop_daemon(daemon, receipt)
        try:
            g6.stop_owned_machines(argparse.Namespace(dotnet=args.dotnet, bundle=args.bundle), work, daemon_env, receipt)
        except Exception as error:  # keep the receipt even if cleanup probes fail
            receipt['ownedMachineCleanupError'] = f'{type(error).__name__}: {error}'
        receipt['finishedAt'] = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
        write_json(work / 'receipt.json', receipt)
        if not args.keep_work:
            cleanup_work(work, receipt)
            write_json(work / 'receipt.json', receipt)
    log(f'receipt: {work / "receipt.json"}')
    return exit_code


if __name__ == '__main__':
    sys.exit(main())
