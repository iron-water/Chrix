#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Offline deterministic tests for sdk/python/agent_exec.py and raw exec streaming."""

from __future__ import annotations

import sys
import threading
import unittest
from collections import deque
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "sdk" / "python"))

import chrix  # noqa: E402
from agent_exec import AgentClient  # noqa: E402


class _NullConnection:
    name = "fake-control"

    def __init__(self) -> None:
        self._closed = False

    @property
    def closed(self) -> bool:
        return self._closed

    def close(self) -> None:
        self._closed = True

    def read_exact(self, *args, **kwargs):
        raise AssertionError("test transport does not accept reads")

    def write_all(self, *args, **kwargs):
        raise AssertionError("test transport does not accept writes")


class FakeStream:
    def __init__(self, chunks=()) -> None:
        self._chunks = deque(chunks)
        self.closed = False
        self.eof = False
        self.reads = 0
        self.writes: list[bytes] = []

    @property
    def remaining(self) -> int:
        return len(self._chunks)

    def read_some(self, max_bytes: int = 65536, timeout=None) -> bytes:
        self.reads += 1
        if self._chunks:
            chunk = self._chunks.popleft()
            if len(chunk) > max_bytes:
                self._chunks.appendleft(chunk[max_bytes:])
                return chunk[:max_bytes]
            return chunk
        self.eof = True
        return b""

    def write(self, data) -> int:
        self.writes.append(bytes(data))
        return len(data)

    def close(self) -> None:
        self.closed = True


class FakeMachine(chrix.MachineClient):
    """In-memory MachineClient transport; no threads, pipes or daemon."""

    def __init__(self, instance_id: str = "inst-1") -> None:
        super().__init__(_NullConnection(), default_timeout=5.0, pipe_name="fake-pipe")
        self._initialized = True
        self._major = 1
        self._capabilities = frozenset()
        self.instance_id = instance_id
        self.machine_get_result = {"instanceId": instance_id}
        self.machine_get_calls: list[dict] = []
        self.exec_calls: list[dict] = []
        self.cancel_calls: list[dict] = []
        self.stream_close_calls: list[dict] = []
        self.stream_opens: list[str] = []
        self.opened_streams: list[FakeStream] = []
        self.pending_streams: list[FakeStream] = []
        self.open_hook = None
        self.exec_handler = None
        self.cancel_handler = None
        self.exec_started = threading.Event()
        self.close_calls = 0

    def call(self, method, parameters=None, *, timeout=None, cancel=None):
        params = {} if parameters is None else dict(parameters)
        if method == "machine.get":
            self.machine_get_calls.append(params)
            value = self.machine_get_result
            if isinstance(value, BaseException):
                raise value
            return value
        if method == "exec.run":
            self.exec_calls.append(params)
            self.exec_started.set()
            value = self.exec_handler(params) if self.exec_handler is not None else {"exit": 0}
            if isinstance(value, BaseException):
                raise value
            return value
        if method == "stream.close":
            self.stream_close_calls.append(params)
            return {"closed": True}
        raise AssertionError(f"unexpected RPC method {method!r}")

    def open_stream(self, direction, *, timeout=None, connect_timeout=10.0):
        self.stream_opens.append(direction)
        index = len(self.stream_opens)
        if self.open_hook is not None:
            self.open_hook(direction, index)
        stream = self.pending_streams.pop(0) if self.pending_streams else FakeStream()
        self.opened_streams.append(stream)
        return chrix.OpenedStream(f"stream-{index}", stream)

    def _cancel_execution(self, cancel_params, *, timeout=10.0):
        self.cancel_calls.append(dict(cancel_params or {}))
        value = self.cancel_handler(cancel_params) if self.cancel_handler is not None else {"cancelled": True}
        if isinstance(value, BaseException):
            raise value
        return value

    def close(self) -> None:
        self.close_calls += 1
        super().close()


class AgentExecTests(unittest.TestCase):
    def _cancelled_exec(self, ack, outcome, *, use_agent=False, raise_on_cancel=True):
        fake = FakeMachine()
        release = threading.Event()

        def exec_handler(_params):
            if not release.wait(5.0):
                raise AssertionError("test did not release exec handler")
            if isinstance(outcome, BaseException):
                raise outcome
            return outcome

        def cancel_handler(_params):
            release.set()
            if isinstance(ack, BaseException):
                raise ack
            return ack

        fake.exec_handler = exec_handler
        fake.cancel_handler = cancel_handler
        cancel = threading.Event()
        box: dict = {}
        agent = AgentClient(fake, "m") if use_agent else None

        def run():
            try:
                if agent is not None:
                    box["value"] = agent.run(["/bin/x"], cancel=cancel)
                else:
                    box["value"] = fake.exec_run(
                        "m", ["/bin/x"], cancel=cancel, raise_on_cancel=raise_on_cancel
                    )
            except BaseException as exc:  # noqa: BLE001 - asserted by the test
                box["error"] = exc

        thread = threading.Thread(target=run, name="test-cancel-exec", daemon=True)
        thread.start()
        try:
            self.assertTrue(fake.exec_started.wait(5.0), "exec.run did not start")
            cancel.set()
            thread.join(5.0)
            self.assertFalse(thread.is_alive(), "exec.run did not settle after cancellation")
        finally:
            release.set()
            thread.join(5.0)
        return fake, agent, box

    def test_stream_callbacks_are_not_also_captured(self):
        fake = FakeMachine()
        out = FakeStream([b"out-a", b"out-b"])
        err = FakeStream([b"err-a", b"err-b"])
        fake.pending_streams[:] = [out, err]
        seen_out: list[bytes] = []
        seen_err: list[bytes] = []
        code, stdout, stderr = fake.exec_run(
            "m", ["/bin/x"], on_stdout=seen_out.append, on_stderr=seen_err.append
        )
        self.assertEqual((code, stdout, stderr), (0, b"", b""))
        self.assertEqual(seen_out, [b"out-a", b"out-b"])
        self.assertEqual(seen_err, [b"err-a", b"err-b"])
        self.assertEqual(fake.stream_opens, ["download", "download"])
        self.assertTrue(out.closed and out.eof and err.closed and err.eof)

        fake2 = FakeMachine()
        out2 = FakeStream([b"streamed"])
        err2 = FakeStream([b"captured"])
        fake2.pending_streams[:] = [out2, err2]
        seen: list[bytes] = []
        code, stdout, stderr = fake2.exec_run(
            "m", ["/bin/x"], on_stdout=seen.append, capture_stderr=True
        )
        self.assertEqual((code, stdout, stderr), (0, b"", b"captured"))
        self.assertEqual(seen, [b"streamed"])

        for kwargs in (
            {"capture_stdout": True, "on_stdout": seen.append},
            {"capture_stderr": True, "on_stderr": seen.append},
            {"on_stdout": "not callable"},
            {"on_stderr": 123},
        ):
            with self.subTest(kwargs=kwargs):
                before_calls = len(fake2.exec_calls)
                before_opens = len(fake2.stream_opens)
                with self.assertRaises(ValueError):
                    fake2.exec_run("m", ["/bin/x"], **kwargs)
                self.assertEqual(len(fake2.exec_calls), before_calls)
                self.assertEqual(len(fake2.stream_opens), before_opens)

    def test_callback_error_drains_stream_and_reports_original(self):
        fake = FakeMachine()
        out = FakeStream([b"one", b"two", b"three"])
        fake.pending_streams[:] = [out]
        seen: list[bytes] = []
        boom = RuntimeError("sink failed")

        def sink(chunk: bytes):
            seen.append(chunk)
            raise boom

        agent = AgentClient(fake, "m")
        with self.assertRaises(RuntimeError) as caught:
            agent.run(["/bin/x"], on_stdout=sink)
        self.assertIs(caught.exception, boom)
        self.assertEqual(seen, [b"one"])
        self.assertEqual(out.remaining, 0)
        self.assertTrue(out.eof and out.closed)
        self.assertFalse(agent.closed)
        self.assertFalse(fake.closed)

    def test_preset_cancel_does_not_dispatch_or_open_streams(self):
        fake = FakeMachine()
        cancel = threading.Event()
        cancel.set()
        agent = AgentClient(fake, "m")
        with self.assertRaises(chrix.Cancelled):
            agent.run(["/bin/x"], cancel=cancel, on_stdout=lambda _chunk: None)
        self.assertEqual(fake.exec_calls, [])
        self.assertEqual(fake.stream_opens, [])
        self.assertFalse(agent.closed)

        fake2 = FakeMachine()
        with self.assertRaises(chrix.Cancelled):
            fake2.exec_run("m", ["/bin/x"], cancel=cancel, on_stdout=lambda _chunk: None)
        self.assertEqual(fake2.exec_calls, [])
        self.assertEqual(fake2.stream_opens, [])
        self.assertEqual(fake2.cancel_calls, [])

    def test_cancel_while_opening_streams_does_not_dispatch(self):
        fake = FakeMachine()
        cancel = threading.Event()
        out = FakeStream([b"ignored"])
        err = FakeStream([b"ignored-err"])
        fake.pending_streams[:] = [out, err]

        def hook(_direction, _index):
            cancel.set()

        fake.open_hook = hook
        agent = AgentClient(fake, "m")
        with self.assertRaises(chrix.Cancelled):
            agent.run(
                ["/bin/x"], cancel=cancel, on_stdout=lambda _chunk: None, on_stderr=lambda _chunk: None
            )
        self.assertEqual(fake.exec_calls, [])
        self.assertEqual(fake.cancel_calls, [])
        self.assertEqual(fake.stream_opens, ["download"])
        self.assertEqual(len(fake.opened_streams), 1)
        self.assertTrue(out.closed)
        self.assertFalse(err.closed)
        self.assertEqual(fake.stream_close_calls, [{"streamId": "stream-1"}])
        self.assertFalse(agent.closed)

    def test_cancel_ack_with_invalid_receipt_is_protocol_error(self):
        for outcome in ({}, {"exit": None}, {"exit": True}, {"exit": "0"}, {"exit": 1.0}):
            with self.subTest(outcome=outcome):
                fake, _agent, box = self._cancelled_exec({"cancelled": True}, outcome)
                self.assertEqual(len(fake.exec_calls), 1)
                self.assertEqual(len(fake.cancel_calls), 1)
                exc = box.get("error")
                self.assertIsInstance(exc, chrix.ProtocolError)
                self.assertNotIsInstance(exc, chrix.Cancelled)

        _fake, _agent, box = self._cancelled_exec(
            {"cancelled": True}, {}, raise_on_cancel=False
        )
        self.assertIsInstance(box.get("error"), chrix.ProtocolError)

        fake2, agent2, box2 = self._cancelled_exec({"cancelled": True}, {}, use_agent=True)
        self.assertIsInstance(box2.get("error"), chrix.ProtocolError)
        self.assertTrue(agent2.closed)
        self.assertFalse(fake2.closed)

    def test_cancellation_requires_ack_and_explicit_withdrawal(self):
        withdraw_32005 = chrix.RpcError(-32005, " cancelled ")
        withdraw_32603 = chrix.RpcError(-32603, "Execution Cancelled Before Guest Launch")
        cases = (
            ("ack_true_result", {"cancelled": True}, {"exit": 143}, chrix.Cancelled),
            ("ack_true_32005", {"cancelled": True}, withdraw_32005, chrix.Cancelled),
            ("ack_true_32603", {"cancelled": True}, withdraw_32603, chrix.Cancelled),
            ("ack_true_other_32005", {"cancelled": True}, chrix.RpcError(-32005, "conflict"), chrix.RpcError),
            (
                "ack_true_other_32603",
                {"cancelled": True},
                chrix.RpcError(-32603, "guest execution transport failed"),
                chrix.RpcError,
            ),
            ("no_ack_result", {"cancelled": False}, {"exit": 0}, None),
            ("malformed_ack_result", {"cancelled": 1}, {"exit": 0}, None),
            ("no_ack_withdraw_error", {"cancelled": False}, withdraw_32603, chrix.RpcError),
            ("cancel_rpc_chrix_error", chrix.ChrixError("cancel unavailable"), {"exit": 0}, None),
            (
                "lost_reply_after_ack",
                {"cancelled": True},
                chrix.ConnectionClosedError("reply lost"),
                chrix.ConnectionClosedError,
            ),
        )
        for name, ack, outcome, expected in cases:
            with self.subTest(case=name):
                fake, _agent, box = self._cancelled_exec(ack, outcome)
                self.assertEqual(len(fake.exec_calls), 1)
                self.assertEqual(len(fake.cancel_calls), 1)
                self.assertEqual(fake.stream_opens, [])
                if expected is None:
                    self.assertNotIn("error", box)
                    self.assertEqual(box["value"], (0, b"", b""))
                    continue
                exc = box.get("error")
                self.assertIsInstance(exc, expected)
                if expected is chrix.Cancelled and isinstance(outcome, chrix.RpcError):
                    self.assertIs(exc.__cause__, outcome)
                if expected is not chrix.Cancelled:
                    self.assertIs(exc, outcome)

        fake, _agent, box = self._cancelled_exec(
            {"cancelled": True}, {"exit": 143}, raise_on_cancel=False
        )
        self.assertEqual(len(fake.exec_calls), 1)
        self.assertEqual(len(fake.cancel_calls), 1)
        self.assertNotIn("error", box)
        self.assertEqual(box["value"], (143, b"", b""))

    def test_agent_binding_cancel_and_lost_reply(self):
        fake, agent, box = self._cancelled_exec({"cancelled": True}, {"exit": 143}, use_agent=True)
        self.assertIsInstance(box.get("error"), chrix.Cancelled)
        self.assertIsNotNone(agent)
        self.assertFalse(agent.closed)
        self.assertFalse(fake.closed)
        fake.exec_handler = lambda _params: {"exit": 7}
        fake.cancel_handler = None
        self.assertEqual(agent.run(["/bin/true"]), 7)

        fake2, agent2, box2 = self._cancelled_exec(
            {"cancelled": True}, chrix.ConnectionClosedError("lost reply"), use_agent=True
        )
        self.assertIsInstance(box2.get("error"), chrix.ConnectionClosedError)
        self.assertTrue(agent2.closed)
        self.assertFalse(fake2.closed)
        self.assertEqual(fake2.close_calls, 0)
        self.assertEqual(len(fake2.exec_calls), 1)

    def test_empty_or_non_integer_exit_is_rejected(self):
        for result in ({}, {"exit": None}, {"exit": True}, {"exit": "0"}, {"exit": 0.0}, None, []):
            with self.subTest(result=result):
                fake = FakeMachine()
                fake.exec_handler = lambda _params, result=result: result
                with self.assertRaises(chrix.ProtocolError):
                    fake.exec_run("m", ["/bin/true"])
        fake = FakeMachine()
        fake.exec_handler = lambda _params: {}
        agent = AgentClient(fake, "m")
        with self.assertRaises(chrix.ProtocolError):
            agent.run(["/bin/true"])
        self.assertTrue(agent.closed)
        self.assertFalse(fake.closed)

    def test_invalid_and_retired_binding(self):
        fake = FakeMachine()
        with self.assertRaises(ValueError):
            AgentClient(fake, "m", expected_id="")
        self.assertEqual(fake.machine_get_calls, [])
        fake.machine_get_result = {"instanceId": "other"}
        with self.assertRaises(chrix.ProtocolError):
            AgentClient(fake, "m", expected_id=fake.instance_id)
        self.assertEqual(fake.machine_get_calls[-1], {"name": "m", "expectedId": "inst-1"})
        fake.machine_get_result = {}
        with self.assertRaises(chrix.ProtocolError):
            AgentClient(fake, "m")
        self.assertFalse(fake.closed)

        agent = AgentClient(FakeMachine(), "m")
        agent.close()
        self.assertTrue(agent.closed)
        self.assertFalse(agent._client.closed)
        self.assertEqual(agent._client.close_calls, 0)
        with self.assertRaises(chrix.ConnectionClosedError):
            agent.run(["/bin/true"])
        with self.assertRaises(chrix.ConnectionClosedError):
            with agent:
                pass

        external = FakeMachine()
        bound = AgentClient(external, "m")
        external.close()
        self.assertTrue(bound.closed)
        with self.assertRaises(chrix.ConnectionClosedError):
            bound.run(["/bin/true"])

        failing = FakeMachine()
        retired = AgentClient(failing, "m")
        failing.exec_handler = lambda _params: chrix.RpcError(-32005, "conflict")
        with self.assertRaises(chrix.RpcError):
            retired.run(["/bin/true"])
        self.assertTrue(retired.closed)
        self.assertFalse(failing.closed)
        with self.assertRaises(chrix.ConnectionClosedError):
            retired.run(["/bin/true"])

    def test_connect_owns_client_and_closes_on_bind_failure(self):
        fake = FakeMachine()
        with mock.patch.object(chrix.MachineClient, "connect", return_value=fake):
            owned = AgentClient.connect("m")
            self.assertEqual(owned.instance_id, "inst-1")
            with owned:
                pass
            self.assertEqual(fake.close_calls, 1)
            self.assertTrue(fake.closed)

        failed = FakeMachine()
        failed.machine_get_result = {"instanceId": "wrong"}
        with mock.patch.object(chrix.MachineClient, "connect", return_value=failed):
            with self.assertRaises(chrix.ProtocolError):
                AgentClient.connect("m", expected_id="inst-1")
            self.assertEqual(failed.close_calls, 1)
            self.assertTrue(failed.closed)

    def test_borrowed_connection_close_and_errors_are_isolated(self):
        fake = FakeMachine()
        one = AgentClient(fake, "m")
        two = AgentClient(fake, "m")
        one.close()
        self.assertEqual(fake.close_calls, 0)
        self.assertFalse(fake.closed)
        fake.exec_handler = lambda _params: {"exit": 5}
        self.assertEqual(two.run(["/bin/x"]), 5)

        other = FakeMachine()
        left = AgentClient(other, "m")
        right = AgentClient(other, "m")
        other.exec_handler = lambda _params: chrix.RpcError(-32005, "conflict")
        with self.assertRaises(chrix.RpcError):
            left.run(["/bin/x"])
        self.assertTrue(left.closed)
        self.assertFalse(right.closed)
        self.assertFalse(other.closed)
        other.exec_handler = lambda _params: {"exit": 3}
        self.assertEqual(right.run(["/bin/x"]), 3)
        self.assertEqual(other.close_calls, 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
