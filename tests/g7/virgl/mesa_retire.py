# SPDX-License-Identifier: MIT
"""Check terminal-state rejection using the private Mesa 26.0.8 EGL demo trace."""
import argparse
import hashlib
import struct
import subprocess
from pathlib import Path


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def word(value):
    return struct.pack('<I', value)


def split_frames(data):
    frames = []
    cursor = 0
    while cursor < len(data):
        count, opcode = struct.unpack_from('<II', data, cursor)
        stop = cursor + 8 + (count if opcode == 8 else 4 * count)
        require(stop <= len(data), 'incomplete vtest trace')
        frames.append((opcode, data[cursor:stop]))
        cursor = stop
    require([f[0] for f in frames] == [8, 10, 7, 11, 9, 1, 2, 6, 2, 7, 7, 4, 7, 6, 6, 3, 6, 3],
            'expected a single EGL clear/read/retire session')
    return [f[1] for f in frames]


def change(data, offset, value):
    return data[:offset] + word(value) + data[offset + 4:]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('exe', type=Path)
    parser.add_argument('requests', type=Path, help='local requests.bin from the Mesa EGL/GLES2 demo')
    args = parser.parse_args()
    exe = args.exe.resolve(strict=True)
    with args.requests.open('rb') as trace:
        data = trace.read(1124)
    require(len(data) == 1123, 'wrong trace length')
    require(hashlib.sha256(data).hexdigest() == '9c93eee4e9c73e144821828998b55c354150ccae6665fcc1d3950af2129a28e6',
            'expected the audited demo request stream')
    frames = split_frames(data)
    first = b''.join(frames[:13])
    state, discard, release, reset, fence = frames[13:]

    def run(wire):
        return subprocess.run([exe, '--stdio'], input=wire, capture_output=True, cwd=exe.parent, timeout=15)

    valid = run(data)
    require(valid.returncode == 0, f'terminal cleanup failed: {valid.stderr!r}')
    require(len(valid.stdout) == 2824 and valid.stdout[1788:2812] == bytes.fromhex('bf8040ff') * 256,
            'unexpected wire pixels before cleanup')
    print('PASS recorded Mesa EGL requests, 256 BGRA8 pixels and clean terminal EOF')

    end = discard + release + reset + fence
    retired = state + discard + release
    for name, tail in (
        ('changed fragment record', change(state, 40, 0) + end),
        ('changed vertex record', change(state, 192, 0) + end),
        ('reused live surface ID', change(state, 20, 1) + end),
        ('duplicate object ID', change(state, 172, 2) + end),
        ('incomplete retirement', state + discard),
        ('unmatched deletion', state + change(discard, 20, 7) + release + reset + fence),
        ('nonzero shader bind', retired + change(reset, 52, 3) + fence),
        ('draw instead of reset', retired + change(reset, 16, 8) + fence),
        ('wrong fence release', retired + reset + change(fence, 8, 1)),
        ('request after retirement', state + end + word(0) + word(10)),
    ):
        require(first + tail != data, f'ineffective mutation {name}')
        result = run(first + tail)
        require(result.returncode == 65 and result.stdout == valid.stdout,
                f'{name}: expected protocol rejection and no additional output: {result.returncode} {result.stderr!r}')
        print('PASS rejected', name)


if __name__ == '__main__':
    main()
