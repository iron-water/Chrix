#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Targeted stdio tests for `chrix task mcp` (P1-04 / P2-05).

The harness compiles product/Tasks/TaskMcp.cs with a deterministic
StubTaskEndpoint and drives it as a real process over pipes, so the MCP
protocol layer is exercised end to end: initialize, tools/list, tools/call,
tool gating, flow control, size bounds, cancellation, EOF/reconnect and
secret redaction. The real TaskEndpoint and environment authorization sit
behind the same SendAsync seam and are covered by the product wiring tests.

Run:
    python -B -m unittest discover -s tests/task-mcp -p "test_*.py" -v
"""
import atexit
import json
import os
import queue
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
PROJECT = HERE / 'harness' / 'TaskMcp.Harness.csproj'
DOTNET = shutil.which('dotnet') or 'dotnet'

MAX_REQUEST_BYTES = 1024 * 1024
OUTPUT_LIMIT_BYTES = 32 * 1024
MAX_IN_FLIGHT = 8
WRITE_TOOLS = ['task_run', 'case_capture', 'case_try', 'case_compare', 'artifact_take', 'task_exec', 'task_output', 'task_cancel']
ALL_TOOLS = ['task_observe'] + WRITE_TOOLS
WRITE_ENV = 'CHRIX_TASK_MCP_WRITE'

_HARNESS_DLL = None
_HARNESS_ARTIFACTS = None


def build_harness(artifacts):
    command = [DOTNET, 'build', str(PROJECT), '-c', 'Release', '--artifacts-path', str(artifacts),
               '-nologo', '-v:q', '--disable-build-servers']
    done = subprocess.run(command, cwd=str(ROOT), capture_output=True, text=True, timeout=300)
    if done.returncode != 0:
        raise RuntimeError('harness build failed:\n' + done.stdout + done.stderr)
    for candidate in artifacts.rglob('task-mcp-harness.dll'):
        if 'bin' in candidate.parts:
            return candidate
    raise RuntimeError('harness dll not found under ' + str(artifacts))


def harness_dll():
    global _HARNESS_DLL, _HARNESS_ARTIFACTS
    if _HARNESS_DLL is None:
        _HARNESS_ARTIFACTS = Path(tempfile.mkdtemp(prefix='chrix-task-mcp-'))
        atexit.register(shutil.rmtree, _HARNESS_ARTIFACTS, True)
        _HARNESS_DLL = build_harness(_HARNESS_ARTIFACTS)
    return _HARNESS_DLL


class Server:
    """One `chrix task mcp` (harness) process with a non-blocking stdout reader."""

    def __init__(self, dll, env=None):
        environment = os.environ.copy()
        for name in list(environment):
            upper = name.upper()
            if upper == WRITE_ENV or upper.endswith('_TOKEN') or upper.endswith('_SECRET'):
                environment.pop(name, None)
        if env:
            environment.update(env)
        self.process = subprocess.Popen(
            [DOTNET, str(dll)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env=environment)
        self.lines = queue.Queue()
        self.buffer = []
        self.stdout_bytes = bytearray()
        self.stderr = bytearray()
        self.last_raw_len = 0
        self._reader = threading.Thread(target=self._read_stdout, daemon=True)
        self._reader.start()
        self._stderr_reader = threading.Thread(target=self._read_stderr, daemon=True)
        self._stderr_reader.start()

    def _read_stdout(self):
        for raw in self.process.stdout:
            self.stdout_bytes.extend(raw)
            self.lines.put(raw)
        self.lines.put(None)

    def _read_stderr(self):
        while True:
            chunk = self.process.stderr.read(4096)
            if not chunk:
                break
            self.stderr.extend(chunk)

    def raw(self, data):
        self.process.stdin.write(data)
        self.process.stdin.flush()

    def send(self, message):
        self.raw((json.dumps(message, ensure_ascii=False) + '\n').encode('utf-8'))

    def request(self, request_id, method, params=None):
        message = {'jsonrpc': '2.0', 'id': request_id, 'method': method}
        if params is not None:
            message['params'] = params
        self.send(message)

    def notify(self, method, params=None):
        message = {'jsonrpc': '2.0', 'method': method}
        if params is not None:
            message['params'] = params
        self.send(message)

    def recv_line(self, timeout=15.0):
        try:
            raw = self.lines.get(timeout=timeout)
        except queue.Empty:
            raise AssertionError('timed out waiting for a stdout line')
        if raw is None:
            raise EOFError('server closed stdout')
        return raw

    def recv(self, timeout=15.0):
        raw = self.recv_line(timeout)
        self.last_raw_len = len(raw)
        return json.loads(raw.decode('utf-8'))

    def response_for(self, request_id, timeout=15.0):
        for index, (message, raw_len) in enumerate(self.buffer):
            if message.get('id') == request_id:
                self.buffer.pop(index)
                self.last_raw_len = raw_len
                return message
        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise AssertionError(f'timed out waiting for response id={request_id!r}; buffered={self.buffer}')
            message = self.recv(remaining)
            if message.get('id') == request_id:
                return message
            self.buffer.append((message, self.last_raw_len))

    def close_stdin(self):
        try:
            self.process.stdin.close()
        except Exception:
            pass

    def wait(self, timeout=10.0):
        return self.process.wait(timeout=timeout)

    def stop(self):
        if self.process.poll() is None:
            self.process.kill()
        try:
            self.process.wait(timeout=5)
        except Exception:
            pass
        for stream in (self.process.stdin, self.process.stdout, self.process.stderr):
            try:
                stream.close()
            except Exception:
                pass


class McpTestCase(unittest.TestCase):
    def setUp(self):
        self.servers = []

    def tearDown(self):
        for server in self.servers:
            server.stop()

    def start(self, env=None):
        server = Server(harness_dll(), env=env)
        self.servers.append(server)
        return server

    def initialize(self, server, request_id=1, protocol='2025-06-18'):
        server.request(request_id, 'initialize', {
            'protocolVersion': protocol,
            'capabilities': {},
            'clientInfo': {'name': 'task-mcp-tests', 'version': '1'},
        })
        return server.response_for(request_id)

    def call_tool(self, server, request_id, name, arguments):
        server.request(request_id, 'tools/call', {'name': name, 'arguments': arguments})
        return server.response_for(request_id)


def tool_text(response):
    result = response['result']
    content = result['content']
    assert len(content) == 1, content
    assert content[0]['type'] == 'text', content
    return content[0]['text']


class InitializeAndDispatchTests(McpTestCase):
    def test_initialize_reports_protocol_capabilities_and_server_info(self):
        server = self.start()
        response = self.initialize(server)
        self.assertNotIn('error', response)
        result = response['result']
        self.assertEqual(result['protocolVersion'], '2025-06-18')
        self.assertEqual(result['serverInfo']['name'], 'chrix-task')
        self.assertEqual(result['capabilities']['tools']['listChanged'], False)
        instructions = result['instructions']
        self.assertIn(str(OUTPUT_LIMIT_BYTES), instructions)
        self.assertIn(WRITE_ENV + '=1', instructions)
        self.assertIn(str(MAX_REQUEST_BYTES), instructions)
        server.notify('notifications/initialized')
        server.request(2, 'ping')
        self.assertEqual(server.response_for(2), {'jsonrpc': '2.0', 'id': 2, 'result': {}})

    def test_initialize_negotiates_supported_versions_and_is_repeatable(self):
        server = self.start()
        self.assertEqual(self.initialize(server, protocol='1999-01-01')['result']['protocolVersion'], '2025-06-18')
        server.request(2, 'initialize', {'protocolVersion': '2024-11-05'})
        self.assertEqual(server.response_for(2)['result']['protocolVersion'], '2024-11-05')
        # A client reconnecting to the same process may initialize again.
        server.request(3, 'initialize', {'protocolVersion': '2025-03-26'})
        self.assertEqual(server.response_for(3)['result']['protocolVersion'], '2025-03-26')

    def test_invalid_envelopes_and_parse_errors_keep_the_server_alive(self):
        server = self.start()
        server.raw(b'not json\n')
        message = server.recv()
        self.assertEqual(message['error']['code'], -32700)
        self.assertIsNone(message['id'])

        server.send({'jsonrpc': '1.0', 'id': 1, 'method': 'ping'})
        message = server.recv()
        self.assertEqual(message['error']['code'], -32600)
        self.assertIsNone(message['id'])

        server.send([{'jsonrpc': '2.0', 'id': 1, 'method': 'ping'}])
        message = server.recv()
        self.assertEqual(message['error']['code'], -32600)

        server.send({'jsonrpc': '2.0', 'id': 2, 'method': 7})
        self.assertEqual(server.recv()['error']['code'], -32600)

        server.send({'jsonrpc': '2.0', 'id': None, 'method': 'ping'})
        message = server.recv()
        self.assertEqual(message['error']['code'], -32600)
        self.assertIsNone(message['id'])

        server.send({'jsonrpc': '2.0', 'id': True, 'method': 'ping'})
        self.assertEqual(server.recv()['error']['code'], -32600)

        server.request(3, 'does/not/exist')
        message = server.response_for(3)
        self.assertEqual(message['error']['code'], -32601)

        server.request(4, 'ping')
        self.assertEqual(server.response_for(4)['result'], {})


class ToolGateTests(McpTestCase):
    def test_tools_list_default_exposes_only_task_observe(self):
        server = self.start()
        self.initialize(server)
        server.request(2, 'tools/list')
        tools = server.response_for(2)['result']['tools']
        self.assertEqual([tool['name'] for tool in tools], ['task_observe'])
        schema = tools[0]['inputSchema']
        self.assertEqual(schema['type'], 'object')
        self.assertEqual(schema['required'], ['taskId'])
        self.assertFalse(schema['additionalProperties'])
        properties = schema['properties']
        self.assertEqual(set(properties), {'taskId', 'since', 'maxBytes', 'waitMs'})
        self.assertEqual(properties['maxBytes']['minimum'], 1024)
        self.assertEqual(properties['maxBytes']['maximum'], 65536)
        self.assertEqual(properties['waitMs']['minimum'], 0)
        self.assertEqual(properties['waitMs']['maximum'], 30000)
        self.assertIn(str(OUTPUT_LIMIT_BYTES), tools[0]['description'])

    def test_tools_list_with_write_flag_exposes_authorized_tools(self):
        server = self.start(env={WRITE_ENV: '1'})
        self.initialize(server)
        server.request(2, 'tools/list')
        tools = server.response_for(2)['result']['tools']
        self.assertEqual([tool['name'] for tool in tools], ALL_TOOLS)
        schemas = {tool['name']: tool['inputSchema'] for tool in tools}
        for name in ALL_TOOLS:
            self.assertEqual(schemas[name]['type'], 'object')
            self.assertFalse(schemas[name]['additionalProperties'])
            self.assertIn('taskId', schemas[name]['required'])
            self.assertIn('taskId', schemas[name]['properties'])

        run = schemas['task_run']
        self.assertEqual(run['required'], ['taskId', 'requestId', 'runtime', 'checkRef', 'dataBaseline', 'maxExecutions'])
        self.assertEqual(run['properties']['runtime']['enum'], ['host-fixture', 'chrix-linux'])
        self.assertEqual(run['properties']['dataBaseline']['enum'], ['D0', 'D1'])
        self.assertEqual(run['properties']['maxExecutions']['minimum'], 1)
        self.assertEqual(run['properties']['maxExecutions']['maximum'], 64)
        self.assertEqual(run['properties']['ttlSeconds']['maximum'], 604800)
        self.assertEqual(set(run['properties']['sources']['properties']), {'S0', 'S1', 'S2'})

        for name in ['case_capture', 'case_try', 'case_compare', 'artifact_take']:
            schema = schemas[name]
            self.assertEqual(schema['required'][:4], ['taskId', 'requestId', 'leaseEpoch', 'expectedRevision'])
            self.assertEqual(schema['properties']['leaseEpoch']['minimum'], 1)
            self.assertEqual(schema['properties']['expectedRevision']['minimum'], 1)

        self.assertEqual(schemas['case_capture']['required'],
                         ['taskId', 'requestId', 'leaseEpoch', 'expectedRevision', 'caseId', 'executionId'])
        self.assertEqual(schemas['case_try']['required'],
                         ['taskId', 'requestId', 'leaseEpoch', 'expectedRevision', 'caseId', 'candidate'])
        self.assertEqual(schemas['case_try']['properties']['requireLive']['type'], 'boolean')
        compare = schemas['case_compare']
        self.assertEqual(compare['required'],
                         ['taskId', 'requestId', 'leaseEpoch', 'expectedRevision', 'caseId', 'vary',
                          'checkRef', 'dataBaseline', 'candidates', 'maxExecutions'])
        self.assertEqual(compare['properties']['vary']['items']['enum'], ['source'])
        self.assertEqual(compare['properties']['candidates']['items']['type'], 'string')
        self.assertEqual(schemas['artifact_take']['required'],
                         ['taskId', 'requestId', 'leaseEpoch', 'expectedRevision', 'artifactId'])

    def test_write_flag_requires_the_exact_value_one(self):
        for value in ('true', 'yes', '0', ' 1', '1 '):
            with self.subTest(value=value):
                server = self.start(env={WRITE_ENV: value})
                self.initialize(server)
                server.request(2, 'tools/list')
                names = [tool['name'] for tool in server.response_for(2)['result']['tools']]
                self.assertEqual(names, ['task_observe'])

    def test_disabled_write_tools_and_unknown_tools_are_rejected(self):
        server = self.start()
        self.initialize(server)
        response = self.call_tool(server, 2, 'task_run', {'taskId': 't-1'})
        self.assertEqual(response['error']['code'], -32602)
        self.assertIn(WRITE_ENV + '=1', response['error']['message'])
        self.assertNotIn('result', response)

        response = self.call_tool(server, 3, 'drop_database', {})
        self.assertEqual(response['error']['code'], -32602)
        self.assertIn('tool not available', response['error']['message'])
        self.assertNotIn('result', response)

        response = self.call_tool(server, 4, 'task_observe', {'taskId': 't-1'})
        self.assertFalse(response['result']['isError'])

    def test_malformed_tool_call_params_are_protocol_errors(self):
        server = self.start()
        self.initialize(server)

        server.request(2, 'tools/call', {'arguments': {'taskId': 't-1'}})
        self.assertEqual(server.response_for(2)['error']['code'], -32602)

        server.request(3, 'tools/call', {'name': 42})
        self.assertEqual(server.response_for(3)['error']['code'], -32602)

        server.request(4, 'tools/call', {'name': 'task_observe', 'arguments': [1, 2]})
        self.assertEqual(server.response_for(4)['error']['code'], -32602)

        server.request(5, 'tools/call', 'not-an-object')
        self.assertEqual(server.response_for(5)['error']['code'], -32602)

        # arguments:null behaves like an empty object and reaches the endpoint.
        server.request(6, 'tools/call', {'name': 'task_observe', 'arguments': None})
        echo = json.loads(tool_text(server.response_for(6)))
        self.assertEqual(echo, {'method': 'task.observe', 'params': {}})


class ForwardingTests(McpTestCase):
    def test_observe_forwards_arguments_as_params_unchanged(self):
        server = self.start()
        self.initialize(server)
        arguments = {'taskId': 'task-42', 'since': 184, 'maxBytes': 4096, 'waitMs': 2500}
        response = self.call_tool(server, 2, 'task_observe', arguments)
        self.assertNotIn('error', response)
        result = response['result']
        self.assertEqual(result['isError'], False)
        echo = json.loads(tool_text(response))
        self.assertEqual(echo['method'], 'task.observe')
        self.assertEqual(echo['params'], arguments)

    def test_write_tools_forward_plan_method_names_and_params(self):
        server = self.start(env={WRITE_ENV: '1'})
        self.initialize(server)
        cases = [
            ('task_run', 'task.run', {
                'taskId': 't-1', 'requestId': 'r-1', 'runtime': 'host-fixture',
                'checkRef': 'prices-v1', 'dataBaseline': 'D0', 'maxExecutions': 4,
                'sources': {'S0': 'SELECT 1;', 'S1': 'SELECT 2;'}, 'goal': 'fix prices', 'ttlSeconds': 3600,
            }),
            ('case_capture', 'case.capture', {
                'taskId': 't-1', 'requestId': 'r-2', 'leaseEpoch': 3, 'expectedRevision': 7,
                'caseId': 'case-1', 'executionId': 'exec-9',
            }),
            ('case_try', 'case.try', {
                'taskId': 't-1', 'requestId': 'r-3', 'leaseEpoch': 3, 'expectedRevision': 7,
                'caseId': 'case-1', 'candidate': 'A', 'requireLive': True,
            }),
            ('case_compare', 'case.compare', {
                'taskId': 't-1', 'requestId': 'r-4', 'leaseEpoch': 3, 'expectedRevision': 7,
                'caseId': 'case-1', 'vary': ['source'], 'checkRef': 'prices-v1',
                'dataBaseline': 'D0', 'candidates': ['A', 'B'], 'maxExecutions': 6,
            }),
            ('artifact_take', 'artifact.take', {
                'taskId': 't-1', 'requestId': 'r-5', 'leaseEpoch': 3, 'expectedRevision': 7,
                'artifactId': 'artifact-91',
            }),
        ]
        for index, (tool, method, arguments) in enumerate(cases, start=10):
            with self.subTest(tool=tool):
                response = self.call_tool(server, index, tool, arguments)
                self.assertNotIn('error', response)
                self.assertEqual(response['result']['isError'], False)
                echo = json.loads(tool_text(response))
                self.assertEqual(echo['method'], method)
                self.assertEqual(echo['params'], arguments)

    def test_error_receipt_becomes_tool_error_with_code_and_message(self):
        server = self.start()
        self.initialize(server)
        response = self.call_tool(server, 2, 'task_observe', {'taskId': 'missing-7', 'stub': 'error'})
        self.assertNotIn('error', response)
        result = response['result']
        self.assertTrue(result['isError'])
        payload = json.loads(tool_text(response))
        self.assertEqual(payload['error']['code'], 'task_not_found')
        self.assertEqual(payload['error']['message'], 'task missing-7 not found')

    def test_numeric_error_code_is_preserved(self):
        server = self.start()
        self.initialize(server)
        response = self.call_tool(server, 2, 'task_observe', {'taskId': 't-1', 'stub': 'numeric_error'})
        payload = json.loads(tool_text(response))
        self.assertTrue(response['result']['isError'])
        self.assertEqual(payload['error']['code'], 409)
        self.assertEqual(payload['error']['message'], 'revision conflict')

    def test_malformed_receipts_become_tool_errors(self):
        server = self.start()
        self.initialize(server)
        for index, behavior in enumerate(['malformed', 'null_receipt'], start=2):
            with self.subTest(behavior=behavior):
                response = self.call_tool(server, index, 'task_observe', {'taskId': 't-1', 'stub': behavior})
                self.assertTrue(response['result']['isError'])
                payload = json.loads(tool_text(response))
                self.assertEqual(payload['error']['code'], 'invalid_receipt')

    def test_endpoint_exception_is_a_redacted_tool_error(self):
        token = 'stub-token-qzhvm-8q7w7i6y-rtdae'
        secret = 'stub-secret-jkhwus-54z0u5-lzvkz'
        server = self.start(env={'STUB_AUTH_TOKEN': token, 'STUB_API_SECRET': secret})
        self.initialize(server)
        response = self.call_tool(server, 2, 'task_observe', {'taskId': 't-1', 'stub': 'throw'})
        self.assertTrue(response['result']['isError'])
        text = tool_text(response)
        self.assertNotIn(token, text)
        self.assertNotIn(secret, text)
        self.assertIn('[redacted]', text)
        payload = json.loads(text)
        self.assertEqual(payload['error']['code'], 'endpoint_failed')
        self.assertIn('stub failure', payload['error']['message'])
        self.assertNotIn(token.encode(), bytes(server.stdout_bytes))
        self.assertNotIn(secret.encode(), bytes(server.stdout_bytes))


class OutputBoundTests(McpTestCase):
    def test_result_at_limit_is_untouched_and_one_byte_over_is_truncated(self):
        server = self.start()
        self.initialize(server)
        # {"blob":"<n x>"} serializes to exactly n + 11 bytes.
        under = OUTPUT_LIMIT_BYTES - 11
        response = self.call_tool(server, 2, 'task_observe', {'taskId': 't-1', 'stub': 'big', 'size': under})
        result = response['result']
        self.assertFalse(result['isError'])
        text = tool_text(response)
        self.assertEqual(len(text.encode('utf-8')), OUTPUT_LIMIT_BYTES)
        self.assertEqual(len(json.loads(text)['blob']), under)

        response = self.call_tool(server, 3, 'task_observe', {'taskId': 't-1', 'stub': 'big', 'size': under + 1})
        text = tool_text(response)
        self.assertLessEqual(len(text.encode('utf-8')), OUTPUT_LIMIT_BYTES)
        payload = json.loads(text)
        self.assertTrue(payload['truncated'])
        self.assertEqual(payload['limitBytes'], OUTPUT_LIMIT_BYTES)
        self.assertEqual(payload['originalBytes'], OUTPUT_LIMIT_BYTES + 1)
        original = '{"blob":"' + 'x' * (under + 1) + '"}'
        self.assertTrue(original.startswith(payload['preview']))
        self.assertGreater(len(payload['preview']), OUTPUT_LIMIT_BYTES - 1024)

    def test_large_result_truncation_is_bounded_on_the_wire(self):
        server = self.start()
        self.initialize(server)
        response = self.call_tool(server, 2, 'task_observe', {'taskId': 't-1', 'stub': 'big', 'size': 300000})
        result = response['result']
        self.assertFalse(result['isError'])
        text = tool_text(response)
        payload = json.loads(text)
        self.assertTrue(payload['truncated'])
        self.assertEqual(payload['limitBytes'], OUTPUT_LIMIT_BYTES)
        self.assertEqual(payload['originalBytes'], 300011)
        self.assertLessEqual(len(text.encode('utf-8')), OUTPUT_LIMIT_BYTES)
        original = '{"blob":"' + 'x' * 300000 + '"}'
        self.assertTrue(original.startswith(payload['preview']))
        self.assertGreater(len(payload['preview']), OUTPUT_LIMIT_BYTES - 1024)
        self.assertLess(server.last_raw_len, 2 * OUTPUT_LIMIT_BYTES + 4096)

    def test_quote_heavy_result_stays_within_limits(self):
        server = self.start()
        self.initialize(server)
        response = self.call_tool(server, 2, 'task_observe', {'taskId': 't-1', 'stub': 'bigquote', 'size': 100000})
        text = tool_text(response)
        payload = json.loads(text)
        self.assertTrue(payload['truncated'])
        self.assertLessEqual(len(text.encode('utf-8')), OUTPUT_LIMIT_BYTES)
        original = '{"quote":"' + '\\"' * 100000 + '"}'
        self.assertTrue(original.startswith(payload['preview']))
        self.assertGreater(len(payload['preview']), 1024)
        self.assertLess(server.last_raw_len, 2 * OUTPUT_LIMIT_BYTES + 4096)

    def test_large_error_message_is_clamped(self):
        server = self.start()
        self.initialize(server)
        response = self.call_tool(server, 2, 'task_observe', {'taskId': 't-1', 'stub': 'bigerror', 'size': 100000})
        self.assertTrue(response['result']['isError'])
        text = tool_text(response)
        self.assertLessEqual(len(text.encode('utf-8')), OUTPUT_LIMIT_BYTES)
        payload = json.loads(text)
        self.assertEqual(payload['error']['code'], 'too_loud')
        self.assertEqual(payload['error']['message'], 'e' * 4000 + '...')
        self.assertLess(server.last_raw_len, 2 * OUTPUT_LIMIT_BYTES + 4096)

    def test_multibyte_result_truncates_on_a_character_boundary(self):
        server = self.start()
        self.initialize(server)
        value = '汉字🙂' * 12000
        response = self.call_tool(server, 2, 'task_observe', {'taskId': 't-1', 'stub': 'text', 'text': value})
        text = tool_text(response)
        self.assertLessEqual(len(text.encode('utf-8')), OUTPUT_LIMIT_BYTES)
        payload = json.loads(text)
        self.assertTrue(payload['truncated'])
        # System.Text.Json leaves BMP text raw and escapes supplementary planes
        # as a surrogate pair of \uXXXX escapes.
        escaped = []
        for character in value:
            code = ord(character)
            if code > 0xFFFF:
                code -= 0x10000
                escaped.append('\\u%04X\\u%04X' % (0xD800 + (code >> 10), 0xDC00 + (code & 0x3FF)))
            else:
                escaped.append(character)
        original = '{"text":"' + ''.join(escaped) + '"}'
        preview = payload['preview']
        self.assertTrue(original.startswith(preview))
        preview.encode('utf-8')  # raises if a surrogate was split
        self.assertGreater(len(preview), 1024)
        self.assertLess(server.last_raw_len, 2 * OUTPUT_LIMIT_BYTES + 4096)


class FlowControlTests(McpTestCase):
    def test_request_line_over_limit_is_rejected_and_server_keeps_serving(self):
        server = self.start()
        self.initialize(server)
        padding = 'x' * (MAX_REQUEST_BYTES + 1000)
        line = json.dumps({
            'jsonrpc': '2.0', 'id': 9, 'method': 'tools/call',
            'params': {'name': 'task_observe', 'arguments': {'taskId': 't-1', 'pad': padding}},
        }, separators=(',', ':')).encode('utf-8')
        self.assertGreater(len(line), MAX_REQUEST_BYTES)
        server.raw(line + b'\n')
        message = server.recv()
        self.assertEqual(message['error']['code'], -32600)
        self.assertIsNone(message['id'])
        self.assertIn(str(MAX_REQUEST_BYTES), message['error']['message'])
        server.request(10, 'ping')
        self.assertEqual(server.response_for(10)['result'], {})

    def test_request_line_exactly_at_limit_is_accepted(self):
        server = self.start()
        self.initialize(server)
        prefix = ('{"jsonrpc":"2.0","id":11,"method":"tools/call","params":'
                  '{"name":"task_observe","arguments":{"taskId":"t-1","pad":"')
        suffix = '"}}}'
        fill = MAX_REQUEST_BYTES - len(prefix) - len(suffix)
        line = (prefix + 'x' * fill + suffix).encode('utf-8')
        self.assertEqual(len(line), MAX_REQUEST_BYTES)
        json.loads(line)
        server.raw(line + b'\n')
        response = server.response_for(11, timeout=20)
        self.assertNotIn('error', response)
        payload = json.loads(tool_text(response))
        self.assertTrue(payload['truncated'])
        self.assertIn('"taskId":"t-1"', payload['preview'])

    def test_concurrency_limit_rejects_ninth_inflight_call(self):
        server = self.start()
        self.initialize(server)
        for index in range(1, MAX_IN_FLIGHT + 1):
            server.request(index, 'tools/call', {
                'name': 'task_observe', 'arguments': {'taskId': 't-1', 'stub': 'slow', 'ms': 1500}})
        server.request(99, 'tools/call', {'name': 'task_observe', 'arguments': {'taskId': 't-1'}})
        rejected = server.response_for(99, timeout=5)
        self.assertEqual(rejected['error']['code'], -32029)
        self.assertIn(f'{MAX_IN_FLIGHT}/{MAX_IN_FLIGHT}', rejected['error']['message'])
        # Protocol requests stay responsive while the tool slots are saturated.
        server.request(101, 'ping')
        self.assertEqual(server.response_for(101, timeout=5)['result'], {})
        for index in range(1, MAX_IN_FLIGHT + 1):
            response = server.response_for(index, timeout=20)
            self.assertFalse(response['result']['isError'])
        server.request(100, 'tools/call', {'name': 'task_observe', 'arguments': {'taskId': 't-1'}})
        self.assertFalse(server.response_for(100)['result']['isError'])

    def test_request_id_is_reusable_after_completion(self):
        server = self.start()
        self.initialize(server)
        server.request(5, 'tools/call', {'name': 'task_observe', 'arguments': {'taskId': 't-1', 'stub': 'slow', 'ms': 200}})
        first = server.response_for(5, timeout=5)
        self.assertFalse(first['result']['isError'])
        server.request(5, 'tools/call', {'name': 'task_observe', 'arguments': {'taskId': 't-1'}})
        second = server.response_for(5, timeout=5)
        self.assertFalse(second['result']['isError'])
        self.assertEqual(json.loads(tool_text(second))['params'], {'taskId': 't-1'})

    def test_duplicate_inflight_request_id_is_rejected(self):
        server = self.start()
        self.initialize(server)
        server.request('dup', 'tools/call', {
            'name': 'task_observe', 'arguments': {'taskId': 't-1', 'stub': 'slow', 'ms': 800}})
        server.request('dup', 'tools/call', {'name': 'task_observe', 'arguments': {'taskId': 't-1'}})
        first = server.response_for('dup', timeout=5)
        second = server.response_for('dup', timeout=10)
        errors = [message for message in (first, second) if 'error' in message]
        results = [message for message in (first, second) if 'result' in message]
        self.assertEqual(len(errors), 1)
        self.assertEqual(errors[0]['error']['code'], -32600)
        self.assertIn('duplicate', errors[0]['error']['message'])
        self.assertEqual(len(results), 1)
        self.assertFalse(results[0]['result']['isError'])


class CancellationTests(McpTestCase):
    def test_cancel_notification_stops_inflight_call(self):
        server = self.start()
        self.initialize(server)
        server.request(77, 'tools/call', {
            'name': 'task_observe', 'arguments': {'taskId': 't-1', 'stub': 'slow', 'ms': 20000}})
        time.sleep(0.25)
        started = time.monotonic()
        server.notify('notifications/cancelled', {'requestId': 77, 'reason': 'test'})
        response = server.response_for(77, timeout=5)
        elapsed = time.monotonic() - started
        self.assertEqual(response['error']['code'], -32800)
        self.assertLess(elapsed, 4)
        # The same id can be reused right away and the server keeps serving.
        server.request(78, 'tools/call', {'name': 'task_observe', 'arguments': {'taskId': 't-1'}})
        self.assertFalse(server.response_for(78)['result']['isError'])

    def test_cancelled_slot_is_free_before_the_error_is_observed(self):
        server = self.start()
        self.initialize(server)
        for index in range(1, MAX_IN_FLIGHT + 1):
            server.request(index, 'tools/call', {
                'name': 'task_observe', 'arguments': {'taskId': 't-1', 'stub': 'slow', 'ms': 1500}})
        server.notify('notifications/cancelled', {'requestId': 1})
        response = server.response_for(1, timeout=5)
        self.assertEqual(response['error']['code'], -32800)
        server.request(50, 'tools/call', {'name': 'task_observe', 'arguments': {'taskId': 't-50'}})
        accepted = server.response_for(50, timeout=5)
        self.assertNotIn('error', accepted)
        self.assertEqual(json.loads(tool_text(accepted))['params'], {'taskId': 't-50'})
        for index in range(2, MAX_IN_FLIGHT + 1):
            self.assertFalse(server.response_for(index, timeout=20)['result']['isError'])

    def test_cancel_with_string_id_and_unknown_request_emits_nothing(self):
        server = self.start()
        self.initialize(server)
        server.request('req-9', 'tools/call', {
            'name': 'task_observe', 'arguments': {'taskId': 't-1', 'stub': 'slow', 'ms': 20000}})
        time.sleep(0.2)
        server.notify('notifications/cancelled', {'requestId': 'req-9'})
        response = server.response_for('req-9', timeout=5)
        self.assertEqual(response['error']['code'], -32800)
        server.notify('notifications/cancelled', {'requestId': 'never-issued'})
        server.notify('notifications/cancelled', 'not-an-object')
        server.request(2, 'ping')
        self.assertEqual(server.response_for(2)['result'], {})
        self.assertEqual(server.buffer, [])


class LifecycleTests(McpTestCase):
    def test_eof_cancels_inflight_calls_and_exits_cleanly(self):
        server = self.start()
        self.initialize(server)
        server.request(5, 'tools/call', {
            'name': 'task_observe', 'arguments': {'taskId': 't-1', 'stub': 'slow', 'ms': 20000}})
        time.sleep(0.25)
        started = time.monotonic()
        server.close_stdin()
        code = server.wait(timeout=8)
        elapsed = time.monotonic() - started
        self.assertEqual(code, 0)
        self.assertLess(elapsed, 4)

    def test_eof_with_endpoint_ignoring_cancellation_exits_bounded(self):
        server = self.start()
        self.initialize(server)
        server.request(6, 'tools/call', {'name': 'task_observe', 'arguments': {'taskId': 't-1', 'stub': 'hang'}})
        time.sleep(0.25)
        started = time.monotonic()
        server.close_stdin()
        code = server.wait(timeout=10)
        elapsed = time.monotonic() - started
        self.assertEqual(code, 2)
        self.assertGreaterEqual(elapsed, 1.0)
        self.assertLess(elapsed, 6.0)

    def test_partial_line_at_eof_exits_2(self):
        server = self.start()
        server.raw(b'{"jsonrpc":"2.0","id":1')
        server.close_stdin()
        self.assertEqual(server.wait(timeout=8), 2)

    def test_reconnect_new_process_continues_from_persisted_cursor(self):
        first = self.start()
        self.initialize(first)
        first.request(2, 'tools/call', {
            'name': 'task_observe', 'arguments': {'taskId': 't-9', 'since': 184}})
        echo = json.loads(tool_text(first.response_for(2)))
        self.assertEqual(echo['params'], {'taskId': 't-9', 'since': 184})
        first.close_stdin()
        self.assertEqual(first.wait(timeout=8), 0)

        second = self.start()
        response = self.initialize(second)
        self.assertEqual(response['result']['protocolVersion'], '2025-06-18')
        second.request(2, 'tools/call', {
            'name': 'task_observe', 'arguments': {'taskId': 't-9', 'since': 184}})
        echo = json.loads(tool_text(second.response_for(2)))
        self.assertEqual(echo['params'], {'taskId': 't-9', 'since': 184})

    def test_stdout_only_carries_protocol_lines_and_stderr_stays_empty(self):
        server = self.start()
        self.initialize(server)
        self.call_tool(server, 2, 'task_observe', {'taskId': 't-1'})
        self.call_tool(server, 3, 'nope', {})
        server.close_stdin()
        self.assertEqual(server.wait(timeout=8), 0)
        time.sleep(0.2)
        lines = [line for line in bytes(server.stdout_bytes).split(b'\n') if line]
        self.assertEqual(len(lines), 3)
        for line in lines:
            message = json.loads(line.decode('utf-8'))
            self.assertEqual(message['jsonrpc'], '2.0')
        self.assertEqual(bytes(server.stderr), b'')


if __name__ == '__main__':
    unittest.main(verbosity=2)
