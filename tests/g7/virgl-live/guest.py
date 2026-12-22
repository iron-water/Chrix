# SPDX-License-Identifier: GPL-2.0-or-later
"""Runs inside the test machine. The only route to vtest is the private guest socket."""
import errno
import socket
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import vtest_smoke as v


def denied():
    with socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM) as probe:
        probe.settimeout(4)
        try:
            probe.connect((2, 4047))
        except OSError as exc:
            if exc.errno not in (errno.ECONNRESET, errno.ECONNREFUSED):
                raise
            print('PASS 4047 refused', exc.errno)
            return
        raise AssertionError('unexpected GPU grant')


def exercise(path):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(12)
        client.connect(path)
        with client.makefile('rb', buffering=0) as reader:
            def expect(data, label):
                v.require(v.read_exact(reader, len(data)) == data, label)
            client.sendall(v.init() + v.frame(v.PING) + v.frame(v.BUSY, 0, 0))
            expect(v.words(0, v.PING, 1, v.BUSY, 0), 'ping')
            client.sendall(v.frame(v.VERSION, 4) + v.frame(v.GET_CAPS2) + v.frame(v.GET_CAPS))
            expect(v.words(1, v.VERSION, 0), 'stream-only protocol')
            v.read_capset(reader, 2, 1408)
            v.read_capset(reader, 1, 308)
            print('PASS guest vtest 0, VIRGL2 and VIRGL', flush=True)
            w, h = 320, 256  # Each direction must replenish at least one 256 KiB window.
            client.sendall(v.resource(1, w, h) + v.submit(v.surface(1, 1), v.command(v.FRAMEBUFFER, 0, 1, 0, 1)))
            read = v.transfer(v.GET, 1, 0, 0, w, h)
            for rgba, sample in [((1, 0, 0, 1), v.RED), ((0, 0, 1, 0), v.BLUE)]:
                client.sendall(v.submit(v.clear(*rgba)) + v.frame(v.BUSY, 1, 1) + read)
                expect(v.words(1, v.BUSY, 0), 'GPU fence')
                expect(sample * (w*h), 'GPU clear mismatch')
                print('PASS GPU clear', sample.hex(), w*h, 'pixels', flush=True)
            raw = bytes(range(256)) * (w*h*4//256)
            client.sendall(v.transfer(v.PUT, 1, 0, 0, w, h, data=raw) + read)
            expect(raw, 'full-duplex upload mismatch')
            print('PASS GPU upload and readback', len(raw), 'bytes', flush=True)


if __name__ == '__main__':
    if sys.argv[1] == 'denied':
        denied()
    else:
        exercise(sys.argv[1])
