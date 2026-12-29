#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Deterministic cancellation at a private broker boundary; same arguments as cli_stream_test.py."""
from base64 import b64decode, b64encode
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import struct
import sys
from threading import Event

from cli_stream_test import CANCEL, LIVE, NAME, MachineClient, denied, main
from agent_exec import AgentClient
from chrix import Cancelled, ConnectionClosedError, RpcError

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'machine-v1'))
from pipewin import PipeServer


class Broker:
    """Only for the newly created, never booted fixture instance. No guest or real process is launched."""
    def __init__(self):
        self.opened, self.closed, self.launched = Event(), Event(), Event()
        self.opens = self.launches = self.cancels = 0
        self.mode = 'blocked'

    def serve(self, listener, done):
        while not done.is_set():
            pipe = listener.accept(timeout=.2)
            if pipe is None:
                continue
            with pipe:
                size, = struct.unpack('<I', pipe.read_exact(4, 5))
                request = json.loads(pipe.read_exact(size, 5))
                result = self.respond(pipe, request)
                if result is not None:
                    status, data = result
                    reply = json.dumps(dict(Exit=status, Base64=b64encode(data).decode())).encode()
                    pipe.write_all(struct.pack('<I', len(reply)) + reply, 5)
                    pipe.flush()

    def respond(self, pipe, request):
        op = request['Op']
        if op == 'daemon-run-id':
            return 0, b'1' * 32
        if op == 'p7-info':
            return 95, b''
        if op == 'run':
            if self.mode == 'legacy':
                if request['Path'] == '/usr/bin/python3':
                    return 127, b''  # relay unavailable before dispatch; only typed exec.run can fall back
                if request['Path'] == '/bin/false':
                    self.launches += 1
                    self.launched.set()
                    assert pipe.read_some(1, 7) == b''
                    return None
            assert request['Path'] == '/bin/true'  # readiness only, never an ARG1 replay
            return 0, bytes(4)
        if op == 'stream-close':
            return 0, b''
        if op == 'process-open':
            self.opens += 1
            if self.mode == 'legacy':
                return 95, b''
            if self.mode == 'blocked':
                self.opened.set()
                assert pipe.read_some(1, 7) == b''  # no descriptor: only cancellation can unblock this
                self.closed.set()
                return None
            return 0, bytes(16) + b'EXE1' + bytes(4)
        assert op == 'stream-io', request
        frame = b64decode(request['Base64'])[4:]
        assert struct.unpack_from('<I', frame)[0] == len(frame) - 4
        body = frame[4:]
        if body[4:8] == b'EXE1':
            self.launches += 1
            self.launched.set()
            if self.mode == 'drop-launch':
                return None  # entire command received, launch acknowledgement lost
            if self.mode == 'stall-launch':
                assert pipe.read_some(1, 5) == b''  # caller's deadline, not a guest exit(124)
                return None
            answer = b'\0'
        elif body[0] == 2:
            self.cancels += 1
            return None  # cancel received, but delivery was never acknowledged
        else:
            answer = struct.pack('<HHHhHH', 0, 0, 0, -1, 0, 1)
        return 0, struct.pack('<IIII', len(frame), 0, 0, len(answer)) + answer


def exercise(rpc, env, iid):
    broker, stop = Broker(), Event()
    cmd = [*LIVE, '--stream', '--timeout', '15', '--', '/bin/false']
    listener = PipeServer('chrix-' + iid)
    lease = Path(env['CHRIX_HOME']) / NAME / 'lease'
    with lease.open('a+b'), ThreadPoolExecutor(2) as pool:
        server = pool.submit(broker.serve, listener, stop)
        try:
            with MachineClient.connect(env['CHRIX_PIPE'], timeout=12) as owner:
                pending = pool.submit(owner.cli_invoke, cmd)
                assert broker.opened.wait(5)
                rc, out, err = rpc.cli_invoke(CANCEL, timeout=4)
                assert rc == 0 and json.loads(out)['cancelled'] and not err
                assert broker.closed.wait(3)
                rc, out, err = pending.result(5)
                assert rc == 130 and not out and err.strip() == b'chrix live: cancelled'
                assert rpc.cli_invoke(CANCEL)[0] == 2 and broker.launches == 0
                print('PASS live cancel interrupted blocked process-open; zero dispatch; local CLI 130')

                broker.opened.clear()
                broker.closed.clear()
                pending = pool.submit(owner.exec_run, NAME, ['/bin/false'], execution_id='pre', expected_id=iid)
                assert broker.opened.wait(5)
                assert rpc.exec_cancel(NAME, 'pre', expected_id=iid, timeout=4) == {'cancelled': True}
                assert broker.closed.wait(3)
                denied(-32603, pending.result, 5)
                denied(-32603, rpc.exec_wait, NAME, 'pre', expected_id=iid)
                assert not rpc.events_query(name=NAME, kinds=['exec.started', 'exec.exited', 'exec.lost'])['items']
                assert broker.launches == 0
                print('PASS exec.cancel before dispatch; no synthetic guest exit/event; wait preserves error')

                broker.opened.clear()
                broker.closed.clear()
                with MachineClient.connect(env['CHRIX_PIPE'], timeout=12) as temporary:
                    pending = pool.submit(temporary.exec_run, NAME, ['/bin/false'], execution_id='gone', expected_id=iid)
                    assert broker.opened.wait(5)
                assert broker.closed.wait(3) and isinstance(pending.exception(5), ConnectionClosedError)
                denied(-32603, rpc.exec_wait, NAME, 'gone', expected_id=iid)
                assert broker.launches == 0
                print('PASS owner disconnect interrupted open; no subsequent launch')

                broker.mode = 'drop-launch'
                denied(-32603, owner.cli_invoke, cmd)
                assert rpc.cli_invoke(CANCEL)[0] == 2 and broker.launches == 1
                print('PASS dropped launch acknowledgement; no success or replay')

                broker.mode = 'drop-cancel'
                broker.launched.clear()
                pending = pool.submit(owner.cli_invoke, cmd)
                assert broker.launched.wait(5)
                denied(-32603, rpc.cli_invoke, CANCEL)
                denied(-32603, pending.result, 5)
                assert (broker.opens, broker.launches, broker.cancels) == (5, 2, 1)
                print('PASS interrupted cancel exchange; no success, duplicate launch or cancel replay')

                broker.mode = 'stall-launch'
                denied(-32603, owner.exec_run, NAME, ['/bin/false'], execution_id='lost',
                       timeout_ms=1000, expected_id=iid)
                denied(-32603, rpc.exec_wait, NAME, 'lost', expected_id=iid)
                assert rpc.exec_cancel(NAME, 'lost', expected_id=iid) == {'cancelled': False}
                assert [e['kind'] for e in rpc.events_query(
                    name=NAME, kinds=['exec.started', 'exec.exited', 'exec.lost'])['items']] == ['exec.lost']
                assert (broker.opens, broker.launches, broker.cancels) == (6, 3, 1)
                print('PASS deadline after dispatch without launch ack; single exec.lost, no inferred exit 124')

                broker.mode = 'legacy'
                broker.launched.clear()
                denied(-32003, owner.cli_invoke, cmd)
                assert not broker.launched.is_set()
                pending = pool.submit(owner.exec_run, NAME, ['/bin/false'], execution_id='old', expected_id=iid)
                assert broker.launched.wait(5)
                denied(-32603, rpc.exec_cancel, NAME, 'old', expected_id=iid)
                denied(-32603, pending.result, 5)
                assert broker.launches == 4
                print('PASS unavailable relay: --stream refused, typed fallback never infers cancellation after handoff')

                broker.mode = 'blocked'
                broker.opened.clear()
                broker.closed.clear()
                cancel = Event()
                with AgentClient(owner, NAME, expected_id=iid) as agent:
                    pending = pool.submit(agent.run, ['/bin/false'], cancel=cancel)
                    assert broker.opened.wait(5)
                    cancel.set()
                    assert broker.closed.wait(3)
                    error = pending.exception(5)
                    assert isinstance(error, Cancelled) and isinstance(error.__cause__, RpcError), error
                    cause = error.__cause__
                    assert (cause.code, cause.message) == (-32603, 'execution cancelled before guest launch')
                    assert not agent.closed and broker.launches == 4
                    print('PASS AgentClient maps acknowledged prelaunch withdrawal to Cancelled; binding retained')

                    broker.mode = 'drop-cancel'
                    broker.launched.clear()
                    cancel = Event()
                    pending = pool.submit(agent.run, ['/bin/false'], cancel=cancel)
                    assert broker.launched.wait(5)
                    cancel.set()
                    denied(-32603, pending.result, 5)
                    assert agent.closed and broker.launches == 5 and broker.cancels == 2
                    print('PASS AgentClient preserves unconfirmed cancellation error; binding retired, no replay')

                broker.mode = 'blocked'
                broker.opened.clear()
                broker.closed.clear()
                stdout, stderr = owner.open_stream('download'), owner.open_stream('download')
                try:
                    pending = pool.submit(owner.call, 'cli.invoke', dict(argv=cmd, cwd='/',
                                          stdout=stdout.stream_id, stderr=stderr.stream_id))
                    assert broker.opened.wait(5)
                    stderr.stream.close()
                    assert rpc.cli_invoke(CANCEL, timeout=4)[0] == 0  # local prevention still confirmed
                    assert broker.closed.wait(3)
                    error = pending.exception(5)
                    assert isinstance(error, RpcError) and (error.code, error.message) == (
                        -32603, 'could not deliver local cancellation status'), error
                    assert broker.launches == 5 and rpc.cli_invoke(CANCEL)[0] == 2
                    print('PASS disconnected stderr during local withdrawal fails original operation; no dispatch')
                finally:
                    stdout.stream.close()
                    stderr.stream.close()
        finally:
            stop.set()
            try:
                server.result(timeout=10)
            finally:
                listener.close()


if __name__ == '__main__':
    main(before_boot=exercise)
