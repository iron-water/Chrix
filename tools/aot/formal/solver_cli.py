# SPDX-License-Identifier: GPL-2.0-or-later
"""Optional offline Z3 CLI adapter for tools/aot/formal/run.py.

The formal proof runner normally uses the pinned Python ``z3`` module. When the
``z3`` command line binary is selected instead (``--z3 auto`` with z3 on PATH,
or an explicit ``--z3 <path>``), this module runs it as a child process with
SMT-LIB 2 fed through stdin. No shell is involved: the executable and flags are
passed to the OS as an argv list, and the obligation text never appears on a
command line.

Every failure is rejected with :class:`SolverCliError` instead of being turned
into a proof answer:

* the CLI is missing or cannot be spawned;
* ``-version`` exits non-zero, writes anything to stderr, prints extra lines or
  reports a version other than the pinned one;
* a solve invocation exits non-zero, writes anything to stderr, exceeds the
  wall clock budget (``timeoutMs`` plus grace), prints ``unknown`` (including
  Z3's own ``-t`` timeout), prints extra output such as a model or a second
  answer, or prints anything that is not exactly ``sat`` or ``unsat``.

The adapter intentionally imports neither ``run.py`` nor ``z3`` so it can be
tested hermetically and reused by other offline harnesses.
"""
from __future__ import annotations

import math
import os
from pathlib import Path
import re
import shutil
import subprocess
from collections.abc import Mapping, Sequence

DEFAULT_SETTINGS = {'name': 'z3', 'version': '5.5.0', 'timeoutMs': 5000, 'randomSeed': 0}
DEFAULT_PROBE_SECONDS = 5.0
DEFAULT_GRACE_SECONDS = 2.0

_SETTING_KEYS = frozenset(DEFAULT_SETTINGS)
_VERSION_RE = re.compile(r'[0-9]+\.[0-9]+\.[0-9]+')
# `z3 -version` prints "Z3 version 5.5.0 - 64 bit"; the z3-solver wheel appends
# " - build hashcode <hex>". Both pinned suffixes are accepted; anything else
# (wrong version, extra lines, unknown suffix text) is rejected.
_BANNER_RE = re.compile(
    r'Z3 version ([0-9]+\.[0-9]+\.[0-9]+)'
    r'(?: - [0-9]+ bit)?'
    r'(?: - build hashcode [0-9a-f]+)?')


class SolverCliError(RuntimeError):
    """Raised whenever the Z3 CLI cannot be trusted as proof evidence."""


def _validated_settings(settings):
    if not isinstance(settings, Mapping):
        raise SolverCliError('solver settings must be a mapping')
    if set(settings) != _SETTING_KEYS:
        raise SolverCliError(
            'solver settings must contain exactly: ' + ', '.join(sorted(_SETTING_KEYS)))
    if settings['name'] != 'z3':
        raise SolverCliError(f"unsupported solver {settings['name']!r}")
    version = settings['version']
    if not isinstance(version, str) or _VERSION_RE.fullmatch(version) is None:
        raise SolverCliError(f'invalid pinned Z3 version {version!r}')
    timeout = settings['timeoutMs']
    if type(timeout) is not int or timeout <= 0:
        raise SolverCliError(f'invalid solver timeoutMs {timeout!r}')
    seed = settings['randomSeed']
    if type(seed) is not int:
        raise SolverCliError(f'invalid solver randomSeed {seed!r}')
    return {'name': 'z3', 'version': version, 'timeoutMs': timeout, 'randomSeed': seed}


def _positive_seconds(value, name):
    if (isinstance(value, bool) or not isinstance(value, (int, float))
            or not math.isfinite(value) or value <= 0):
        raise SolverCliError(f'{name} must be a positive finite number')
    return float(value)


def resolve_command(exe):
    """Return the argv prefix for *exe* without ever invoking a shell.

    *exe* is either a single executable name/path (resolved on PATH when it has
    no directory component) or an argv prefix such as ``[sys.executable,
    'fake_z3.py']``. Every element is passed to the OS as its own argv entry.
    """
    if isinstance(exe, (str, os.PathLike)):
        raw = [exe]
    elif isinstance(exe, Sequence) and not isinstance(exe, (bytes, bytearray)):
        raw = list(exe)
    else:
        raise SolverCliError('executable must be a path or an argv prefix')
    try:
        parts = [os.fspath(part) for part in raw]
    except TypeError as exc:
        raise SolverCliError('executable must contain only paths and strings') from exc
    if not parts or any(not isinstance(part, str) or not part or '\x00' in part for part in parts):
        raise SolverCliError('empty or malformed executable command')
    head, tail = parts[0], parts[1:]
    if os.path.dirname(head):
        candidate = Path(head)
        if not candidate.is_file():
            raise SolverCliError(f'Z3 CLI not found: {head}')
        head = str(candidate.resolve())
    else:
        found = shutil.which(head)
        if not found:
            raise SolverCliError(f'Z3 CLI not found on PATH: {head}')
        head = found
    return [head, *tail]


def _run(argv, stdin_bytes, timeout_seconds):
    try:
        proc = subprocess.Popen(
            argv,
            stdin=subprocess.PIPE if stdin_bytes is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            shell=False,
        )
    except OSError as exc:
        raise SolverCliError(f'cannot start Z3 CLI {argv[0]}: {exc}') from exc
    try:
        out, err = proc.communicate(input=stdin_bytes, timeout=timeout_seconds)
    except subprocess.TimeoutExpired as exc:
        _kill(proc)
        raise SolverCliError(f'Z3 CLI timed out after {timeout_seconds:g}s') from exc
    return proc.returncode, out or b'', err or b''


def _kill(proc):
    try:
        proc.kill()
    except OSError:
        pass
    try:
        proc.communicate(timeout=1.0)
    except (subprocess.TimeoutExpired, OSError, ValueError):
        for stream in (proc.stdin, proc.stdout, proc.stderr):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass
        try:
            proc.wait(timeout=1.0)
        except (subprocess.TimeoutExpired, OSError):
            pass


def _decode(raw, what):
    try:
        return raw.decode('utf-8')
    except UnicodeDecodeError as exc:
        raise SolverCliError(f'{what} is not valid UTF-8') from exc


def _snippet(raw, limit=200):
    return raw.decode('utf-8', errors='replace')[:limit]


def _one_line(raw, what):
    text = _decode(raw, what).replace('\r\n', '\n')
    if text.endswith('\n'):
        text = text[:-1]
    if '\n' in text or '\r' in text:
        raise SolverCliError(f'{what} has extra output: {text[:200]!r}')
    return text


def _probe(command, version, timeout_seconds):
    timeout = _positive_seconds(timeout_seconds, 'probe_seconds')
    rc, out, err = _run([*command, '-version'], None, timeout)
    if rc != 0:
        detail = _snippet(err) or _snippet(out)
        raise SolverCliError(f'Z3 CLI -version exited with code {rc}: {detail}')
    if err:
        raise SolverCliError(f'Z3 CLI -version wrote extra stderr output: {_snippet(err)}')
    line = _one_line(out, 'Z3 CLI -version output')
    if not line:
        raise SolverCliError('Z3 CLI -version produced no output')
    match = _BANNER_RE.fullmatch(line)
    if match is None:
        raise SolverCliError(f'unrecognized Z3 CLI version output: {line[:200]!r}')
    if match.group(1) != version:
        raise SolverCliError(f'unpinned Z3 CLI version {match.group(1)} (need {version})')
    return match.group(1)


def _parse_answer(raw):
    if not raw:
        raise SolverCliError('Z3 CLI produced no output')
    text = _decode(raw, 'Z3 CLI output').replace('\r\n', '\n')
    if text.endswith('\n'):
        text = text[:-1]
    if text in ('sat', 'unsat'):
        return text
    if text == 'unknown' or text.startswith('unknown '):
        raise SolverCliError('Z3 CLI returned unknown')
    if '\n' in text or '\r' in text:
        raise SolverCliError(f'Z3 CLI produced extra output: {text[:200]!r}')
    if not text:
        raise SolverCliError('Z3 CLI produced no answer')
    raise SolverCliError(f'cannot parse Z3 CLI output: {text[:200]!r}')


def check_version(exe, settings=DEFAULT_SETTINGS, *, timeout_seconds=DEFAULT_PROBE_SECONDS):
    """Run ``exe -version`` and require the pinned Z3 version and clean output."""
    pinned = _validated_settings(settings)
    command = resolve_command(exe)
    return _probe(command, pinned['version'], timeout_seconds)


def make_solver(exe, settings=DEFAULT_SETTINGS, *, grace_seconds=DEFAULT_GRACE_SECONDS,
                probe_seconds=DEFAULT_PROBE_SECONDS):
    """Pin a Z3 CLI executable and return ``solve(smt2) -> 'sat' | 'unsat'``.

    The version probe runs once here. Each solve call starts a fresh process,
    writes the SMT-LIB 2 text to its stdin (a missing trailing newline is
    appended; nothing else is altered) and rejects any answer that is not
    exactly ``sat`` or ``unsat`` with clean stderr and exit code 0.
    """
    pinned = _validated_settings(settings)
    grace = _positive_seconds(grace_seconds, 'grace_seconds')
    command = resolve_command(exe)
    _probe(command, pinned['version'], probe_seconds)
    argv = [*command, '-in', '-smt2', f"-t:{pinned['timeoutMs']}",
            f"smt.random_seed={pinned['randomSeed']}"]
    timeout = pinned['timeoutMs'] / 1000 + grace

    def solve(text):
        if not isinstance(text, str):
            raise SolverCliError('SMT2 input must be a string')
        if not text.strip():
            raise SolverCliError('SMT2 input is empty')
        if '\x00' in text:
            raise SolverCliError('SMT2 input contains NUL')
        if not text.endswith('\n'):
            text += '\n'
        try:
            payload = text.encode('utf-8')
        except UnicodeEncodeError as exc:
            raise SolverCliError('SMT2 input is not valid UTF-8 text') from exc
        rc, out, err = _run(argv, payload, timeout)
        if rc != 0:
            detail = _snippet(err) or _snippet(out)
            raise SolverCliError(f'Z3 CLI exited with code {rc}: {detail}')
        if err:
            raise SolverCliError(f'Z3 CLI wrote extra stderr output: {_snippet(err)}')
        return _parse_answer(out)

    return solve
