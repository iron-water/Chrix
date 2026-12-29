# SPDX-License-Identifier: GPL-2.0-or-later
"""Instance-bound, non-PTY execution over a reusable Machine API connection."""

from __future__ import annotations

import threading
import uuid
from collections.abc import Callable, Sequence

from chrix import (
    Cancelled, ChrixError, ConnectionClosedError, InvalidParamsError,
    MachineClient, ProtocolError, UnsupportedError,
)


class AgentClient:
    """Bind once, run independent commands, never reconnect or replay a job.

    ``connect`` owns its transport. The constructor borrows an existing one,
    for example to bind a freshly forked child on the parent's connection.
    Use one cancellation Event per call. Callbacks run on separate reader
    threads and receive unframed bytes, not necessarily a complete line.
    """

    def __init__(self, client: MachineClient, name: str, *, expected_id: str | None = None):
        if expected_id is not None and not expected_id:
            raise ValueError("expected_id cannot be empty")
        machine = client.machine_get(name, expected_id=expected_id)
        identity = machine.get("instanceId") if isinstance(machine, dict) else None
        if not isinstance(identity, str) or not identity or (expected_id is not None and identity != expected_id):
            raise ProtocolError("machine.get did not confirm the requested instance")
        self._client = client
        self._name = name
        self._instance_id = identity
        self._owns_client = False
        self._closed = threading.Event()

    @classmethod
    def connect(cls, name: str, *, pipe_name: str | None = None, expected_id: str | None = None) -> AgentClient:
        client = MachineClient.connect(pipe_name)
        try:
            bound = cls(client, name, expected_id=expected_id)
        except BaseException:
            client.close()
            raise
        bound._owns_client = True
        return bound

    @property
    def instance_id(self) -> str:
        return self._instance_id

    @property
    def closed(self) -> bool:
        return self._closed.is_set() or self._client.closed

    def run(
        self, argv: Sequence[str], *, cwd: str = "/", stdin: bytes | None = None,
        timeout_ms: int = 120_000, on_stdout: Callable[[bytes], None] | None = None,
        on_stderr: Callable[[bytes], None] | None = None, cancel: threading.Event | None = None,
    ) -> int:
        """Return the guest exit code. Omitted outputs are discarded, not buffered.

        A command may have run even if a transport error is reported. The
        binding is then unusable. A new binding requires an explicit decision
        by the caller; never retry a command just because the reply was lost.
        """
        if self.closed:
            raise ConnectionClosedError("agent binding is closed")
        if cancel is not None and cancel.is_set():
            raise Cancelled("execution cancelled before dispatch")
        if isinstance(argv, (str, bytes)) or not argv:
            raise ValueError("argv must be a non-empty sequence of arguments")
        if type(timeout_ms) is not int or timeout_ms <= 0:
            raise ValueError("timeout_ms must be a positive integer")
        try:
            code, _, _ = self._client.exec_run(
                self._name, list(argv), expected_id=self._instance_id,
                execution_id="agent-" + uuid.uuid4().hex, cwd=cwd, stdin=stdin,
                timeout_ms=timeout_ms, timeout=timeout_ms / 1000 + 15,
                on_stdout=on_stdout, on_stderr=on_stderr, cancel=cancel,
            )
            if cancel is not None and cancel.is_set():
                # A normal reply raced cancellation or its acknowledgement
                # was lost. Return the actual exit, never claim cancellation.
                self._closed.set()
            return code
        except (Cancelled, InvalidParamsError, UnsupportedError):
            # Pre-dispatch rejection or confirmed cancellation, not a lost RPC.
            raise
        except ChrixError:
            # Retire the binding, not other in-flight calls on this transport.
            # Its owner closes it at context exit, even after retirement.
            self._closed.set()
            raise

    def close(self) -> None:
        self._closed.set()
        if self._owns_client:
            self._client.close()

    def __enter__(self) -> AgentClient:
        if self.closed:
            raise ConnectionClosedError("agent binding is closed")
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()
