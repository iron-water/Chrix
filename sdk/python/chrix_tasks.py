# SPDX-License-Identifier: GPL-2.0-or-later
"""Zero-dependency Python client for the Chrix task RPC (``chrix task rpc``).

Transport: one child process per call. The caller supplies an argv prefix
(for example ``["dotnet", "C:/Chrix/chrix.dll"]``); the client appends
``task rpc``, writes one UTF-8 JSON object ``{"method": ..., "params": {...}}``
to stdin and closes it, then reads one JSON response from stdout:
``{"ok": true, "result": {...}}`` or
``{"ok": false, "error": {"code": "...", "message": "..."}}``.

Rules enforced here:
  * one request per process; malformed, truncated, non-JSON or oversized
    stdout is rejected and never retried;
  * the whole call is bounded by a timeout: on expiry the child is killed and
    ``TaskTimeoutError`` is raised, never a retry;
  * parameter names are passed through verbatim (camelCase as given, null
    members preserved);
  * authorization travels only through the caller-provided environment
    variable ``CHRIX_TASK_TOKEN`` (inherited or set with ``token=``); the state
    directory is carried by ``CHRIX_HOME``;
  * the token never appears in argv, stdin JSON, ``repr()`` or error messages
    (diagnostic text is redacted).
"""

from __future__ import annotations

import json
import math
import os
import subprocess
import threading
import time
from collections.abc import Iterable, Mapping
from typing import Any

__all__ = [
    "DEFAULT_MAX_OUTPUT_BYTES",
    "DEFAULT_TIMEOUT",
    "TASK_METHODS",
    "TaskCancelledError",
    "TaskClient",
    "TaskError",
    "TaskProtocolError",
    "TaskRpcError",
    "TaskTimeoutError",
    "TaskTransportError",
]

TASK_METHODS = (
    "task.run",
    "task.observe",
    "case.capture",
    "case.try",
    "case.compare",
    "artifact.take",
    "task.handover",
    "task.release",
    "task.cancel",
    "task.exec",
    "task.output",
    "effect.request",
    "effect.status",
    "effect.decide",
    "effect.send",
)
_METHOD_SET = frozenset(TASK_METHODS)
DEFAULT_TIMEOUT = 60.0
DEFAULT_MAX_OUTPUT_BYTES = 1024 * 1024
_STDERR_LIMIT = 64 * 1024
_SNIPPET_CHARS = 512
_READ_CHUNK = 65536
_POLL_SECONDS = 0.05


# ---------------------------------------------------------------------------
# errors
# ---------------------------------------------------------------------------

class TaskError(RuntimeError):
    """Base class for every task RPC client failure."""


class TaskRpcError(TaskError):
    """The task service answered ``{"ok": false, "error": {code, message}}``."""

    def __init__(self, code: str, message: str, *, method: str | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.method = method


class TaskProtocolError(TaskError):
    """Malformed, truncated, oversized or otherwise invalid stdout/envelope."""


class TaskTimeoutError(TaskError):
    """The task RPC process did not finish within the call timeout."""


class TaskTransportError(TaskError):
    """The child could not be started or exited without a usable response."""

    def __init__(self, message: str, *, exit_code: int | None = None) -> None:
        super().__init__(message)
        self.exit_code = exit_code


class TaskCancelledError(TaskError):
    """The caller requested cancellation while the task RPC was running."""


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def _reject_constant(_value: str) -> Any:
    raise ValueError("invalid JSON constant")


def _redact(text: str, token: str) -> str:
    if not token or not text:
        return text
    return text.replace(token, "[redacted]")


def _snippet(data: bytes, token: str) -> str:
    if not data:
        return ""
    text = data.decode("utf-8", "replace")
    text = " ".join(_redact(text, token).split())
    if len(text) > _SNIPPET_CHARS:
        text = text[:_SNIPPET_CHARS] + "…"
    return text


def _kill_only(proc: subprocess.Popen[bytes]) -> None:
    try:
        if proc.poll() is None:
            proc.kill()
    except (OSError, ValueError):
        pass


def _terminate(proc: subprocess.Popen[bytes]) -> None:
    _kill_only(proc)
    try:
        proc.wait(timeout=5.0)
    except (subprocess.TimeoutExpired, OSError, ValueError):
        pass


def _close_quietly(stream: Any) -> None:
    try:
        if stream is not None:
            stream.close()
    except (OSError, ValueError):
        pass


def _check_timeout(value: Any, name: str = "timeout") -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise TypeError(f"{name} must be a number of seconds")
    result = float(value)
    if not math.isfinite(result) or result <= 0:
        raise ValueError(f"{name} must be a positive finite number of seconds")
    return result


def _check_positive_int(value: Any, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{name} must be an integer")
    if value <= 0:
        raise ValueError(f"{name} must be positive")
    return value


def _check_env_text(value: Any, name: str, *, allow_empty: bool) -> str:
    if not isinstance(value, str):
        raise TypeError(f"{name} must be a string")
    if "\x00" in value:
        raise ValueError(f"{name} must not contain NUL")
    if not allow_empty and not value.strip():
        raise ValueError(f"{name} must be non-empty")
    return value


# ---------------------------------------------------------------------------
# client
# ---------------------------------------------------------------------------

class TaskClient:
    """Stateless one-shot client for the ``chrix task rpc`` subcommand.

    Every :meth:`call` launches a fresh process from the argv prefix plus
    ``task rpc``; the client is safe to share between threads.
    """

    __slots__ = ("_prefix", "_token", "_home", "_env", "_timeout", "_max_output_bytes", "_cwd")

    def __init__(
        self,
        command_prefix: Iterable[str],
        *,
        token: str | None = None,
        home: str | None = None,
        env: Mapping[str, str] | None = None,
        timeout: float = DEFAULT_TIMEOUT,
        max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES,
        cwd: str | os.PathLike[str] | None = None,
    ) -> None:
        if isinstance(command_prefix, (str, bytes, bytearray)):
            raise TypeError("command_prefix must be a sequence of strings, not a single string")
        try:
            prefix = tuple(command_prefix)
        except TypeError:
            raise TypeError("command_prefix must be an iterable of strings") from None
        if not prefix:
            raise ValueError("command_prefix must not be empty")
        for index, part in enumerate(prefix):
            if not isinstance(part, str):
                raise TypeError(f"command_prefix[{index}] must be a string")
            if "\x00" in part:
                raise ValueError(f"command_prefix[{index}] must not contain NUL")
        if not prefix[0].strip():
            raise ValueError("command_prefix[0] must be a non-empty executable")

        checked_token = None
        if token is not None:
            checked_token = _check_env_text(token, "token", allow_empty=False)
        checked_home = None
        if home is not None:
            checked_home = _check_env_text(home, "home", allow_empty=True)

        checked_env: dict[str, str] | None = None
        if env is not None:
            if not isinstance(env, Mapping):
                raise TypeError("env must be a mapping of strings to strings")
            checked_env = {}
            for key, value in env.items():
                if not isinstance(key, str) or not key or "\x00" in key or "=" in key:
                    raise ValueError("env keys must be non-empty strings without NUL or '='")
                if not isinstance(value, str):
                    raise TypeError("env values must be strings")
                if "\x00" in value:
                    raise ValueError("env values must not contain NUL")
                checked_env[key] = value

        checked_cwd: str | None = None
        if cwd is not None:
            path = os.fspath(cwd)
            if not isinstance(path, str) or "\x00" in path:
                raise TypeError("cwd must be a string path")
            checked_cwd = path

        self._prefix = prefix
        self._token = checked_token
        self._home = checked_home
        self._env = checked_env
        self._timeout = _check_timeout(timeout)
        self._max_output_bytes = _check_positive_int(max_output_bytes, "max_output_bytes")
        self._cwd = checked_cwd

    def __repr__(self) -> str:
        return (
            f"TaskClient(command_prefix={list(self._prefix)!r}, timeout={self._timeout!r}, "
            f"max_output_bytes={self._max_output_bytes!r})"
        )

    # -- public methods ----------------------------------------------------

    def call(
        self,
        method: str,
        params: Mapping[str, Any] | None = None,
        *,
        timeout: float | None = None,
        cancel: threading.Event | None = None,
    ) -> dict[str, Any]:
        """Run one task RPC request and return its ``result`` object."""
        if not isinstance(method, str):
            raise TypeError("method must be a string")
        if method not in _METHOD_SET:
            raise ValueError(f"unsupported task method: {method}")
        if params is None:
            payload: dict[str, Any] = {}
        elif isinstance(params, Mapping):
            payload = dict(params)
        else:
            raise TypeError("params must be a JSON object (mapping) or None")
        for key in payload:
            if not isinstance(key, str):
                raise TypeError("params keys must be strings")
        try:
            body = json.dumps(
                {"method": method, "params": payload},
                ensure_ascii=False,
                separators=(",", ":"),
                allow_nan=False,
            ).encode("utf-8")
        except ValueError:
            raise ValueError("params must contain only valid JSON values") from None
        except TypeError:
            raise TypeError("params must contain only JSON-serializable values") from None

        effective_timeout = self._timeout if timeout is None else _check_timeout(timeout)
        if cancel is not None and not callable(getattr(cancel, "is_set", None)):
            raise TypeError("cancel must be a threading.Event-like object")

        child_env = self._child_env()
        effective_token = child_env.get("CHRIX_TASK_TOKEN") or ""
        argv = [*self._prefix, "task", "rpc"]
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0
        try:
            proc = subprocess.Popen(
                argv,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                cwd=self._cwd,
                env=child_env,
                shell=False,
                creationflags=creationflags,
            )
        except OSError as exc:
            raise TaskTransportError(
                f"could not start task RPC command: {exc.strerror or type(exc).__name__}"
            ) from None

        max_output = self._max_output_bytes
        out_chunks: list[bytes] = []
        out_length = 0
        out_overflow = threading.Event()
        stderr_buf = bytearray()
        stdin_error: BaseException | None = None

        def read_stdout() -> None:
            nonlocal out_length
            try:
                while True:
                    chunk = proc.stdout.read(_READ_CHUNK)
                    if not chunk:
                        return
                    if out_length + len(chunk) > max_output:
                        out_overflow.set()
                        _kill_only(proc)
                        return
                    out_chunks.append(chunk)
                    out_length += len(chunk)
            except (OSError, ValueError):
                return

        def read_stderr() -> None:
            try:
                while True:
                    chunk = proc.stderr.read(_READ_CHUNK)
                    if not chunk:
                        return
                    room = _STDERR_LIMIT - len(stderr_buf)
                    if room > 0:
                        stderr_buf.extend(chunk[:room])
            except (OSError, ValueError):
                return

        def write_stdin() -> None:
            nonlocal stdin_error
            try:
                proc.stdin.write(body)
                proc.stdin.flush()
            except (OSError, ValueError) as exc:
                stdin_error = exc
            finally:
                _close_quietly(proc.stdin)

        out_thread = threading.Thread(target=read_stdout, name="chrix-task-stdout", daemon=True)
        err_thread = threading.Thread(target=read_stderr, name="chrix-task-stderr", daemon=True)
        writer_thread = threading.Thread(target=write_stdin, name="chrix-task-stdin", daemon=True)
        out_thread.start()
        err_thread.start()
        writer_thread.start()

        deadline = time.monotonic() + effective_timeout
        outcome: str | None = None
        while True:
            if cancel is not None and cancel.is_set():
                outcome = "cancelled"
                _terminate(proc)
                break
            if out_overflow.is_set():
                outcome = "overflow"
                _terminate(proc)
                break
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                outcome = "timeout"
                _terminate(proc)
                break
            try:
                proc.wait(timeout=min(remaining, _POLL_SECONDS))
                break
            except subprocess.TimeoutExpired:
                continue

        out_thread.join(2.0)
        err_thread.join(2.0)
        writer_thread.join(2.0)
        if out_thread.is_alive() or err_thread.is_alive():
            _close_quietly(proc.stdout)
            _close_quietly(proc.stderr)
            out_thread.join(0.5)
            err_thread.join(0.5)
            if outcome is None:
                outcome = "unclosed"
        if proc.returncode is None:
            _terminate(proc)
        _ = stdin_error  # the stdout envelope is authoritative when one exists

        if outcome is None and out_overflow.is_set():
            outcome = "overflow"
        if outcome == "timeout":
            raise TaskTimeoutError(f"task RPC timed out after {effective_timeout:g}s")
        if outcome == "cancelled":
            raise TaskCancelledError("task RPC was cancelled")
        if outcome == "overflow":
            raise TaskProtocolError(f"task RPC output exceeded {max_output} bytes")
        if outcome == "unclosed":
            raise TaskTransportError("task RPC output did not reach EOF after the process exited")

        return _parse_response(
            b"".join(out_chunks), bytes(stderr_buf), proc.returncode, method, effective_token
        )

    def task_run(self, params: Mapping[str, Any] | None = None, **options: Any) -> dict[str, Any]:
        return self.call("task.run", params, **options)

    def task_observe(self, params: Mapping[str, Any] | None = None, **options: Any) -> dict[str, Any]:
        return self.call("task.observe", params, **options)

    def case_capture(self, params: Mapping[str, Any] | None = None, **options: Any) -> dict[str, Any]:
        return self.call("case.capture", params, **options)

    def case_try(self, params: Mapping[str, Any] | None = None, **options: Any) -> dict[str, Any]:
        return self.call("case.try", params, **options)

    def case_compare(self, params: Mapping[str, Any] | None = None, **options: Any) -> dict[str, Any]:
        return self.call("case.compare", params, **options)

    def artifact_take(self, params: Mapping[str, Any] | None = None, **options: Any) -> dict[str, Any]:
        return self.call("artifact.take", params, **options)

    def task_handover(self, params: Mapping[str, Any] | None = None, **options: Any) -> dict[str, Any]:
        return self.call("task.handover", params, **options)

    def task_release(self, params: Mapping[str, Any] | None = None, **options: Any) -> dict[str, Any]:
        return self.call("task.release", params, **options)

    def task_cancel(self, params: Mapping[str, Any] | None = None, **options: Any) -> dict[str, Any]:
        return self.call("task.cancel", params, **options)

    def task_exec(self, params: Mapping[str, Any] | None = None, **options: Any) -> dict[str, Any]:
        return self.call("task.exec", params, **options)

    def task_output(self, params: Mapping[str, Any] | None = None, **options: Any) -> dict[str, Any]:
        return self.call("task.output", params, **options)

    def effect_request(self, params: Mapping[str, Any] | None = None, **options: Any) -> dict[str, Any]:
        return self.call("effect.request", params, **options)

    def effect_status(self, params: Mapping[str, Any] | None = None, **options: Any) -> dict[str, Any]:
        return self.call("effect.status", params, **options)

    def effect_decide(self, params: Mapping[str, Any] | None = None, **options: Any) -> dict[str, Any]:
        return self.call("effect.decide", params, **options)

    def effect_send(self, params: Mapping[str, Any] | None = None, **options: Any) -> dict[str, Any]:
        return self.call("effect.send", params, **options)

    # -- internals ---------------------------------------------------------

    def _child_env(self) -> dict[str, str]:
        env = dict(self._env) if self._env is not None else dict(os.environ)
        if self._token is not None:
            env["CHRIX_TASK_TOKEN"] = self._token
        if self._home is not None:
            env["CHRIX_HOME"] = self._home
        return env


def _parse_response(
    stdout: bytes, stderr: bytes, exit_code: int | None, method: str, token: str
) -> dict[str, Any]:
    if not stdout:
        snippet = _snippet(stderr, token)
        message = f"task RPC process exited with code {exit_code} without a response"
        if snippet:
            message += ": " + snippet
        raise TaskTransportError(message, exit_code=exit_code)

    try:
        text = stdout.decode("utf-8")
    except UnicodeDecodeError:
        raise TaskProtocolError("task RPC stdout is not valid UTF-8") from None
    if text.startswith("\ufeff"):
        text = text[1:]
    try:
        envelope = json.loads(text, parse_constant=_reject_constant)
    except (ValueError, RecursionError):
        raise TaskProtocolError("task RPC stdout is not a single valid JSON value") from None

    if not isinstance(envelope, dict):
        raise TaskProtocolError("task RPC response must be a JSON object")
    if "ok" not in envelope or type(envelope["ok"]) is not bool:
        raise TaskProtocolError("task RPC response must contain a boolean 'ok'")

    if envelope["ok"]:
        if envelope.get("error") is not None:
            raise TaskProtocolError("task RPC success response must not contain 'error'")
        result = envelope.get("result")
        if not isinstance(result, dict):
            raise TaskProtocolError("task RPC success response must contain an object 'result'")
        return result

    if envelope.get("result") is not None:
        raise TaskProtocolError("task RPC error response must not contain 'result'")
    error = envelope.get("error")
    if not isinstance(error, dict):
        raise TaskProtocolError("task RPC error response must contain an object 'error'")
    code = error.get("code")
    message = error.get("message")
    if not isinstance(code, str) or not code:
        raise TaskProtocolError("task RPC error.code must be a non-empty string")
    if not isinstance(message, str) or not message:
        raise TaskProtocolError("task RPC error.message must be a non-empty string")
    raise TaskRpcError(code, _redact(message, token), method=method)
