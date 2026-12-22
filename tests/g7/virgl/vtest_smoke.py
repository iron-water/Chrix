# SPDX-License-Identifier: MIT
"""Exercise Mesa's vtest 0 framing against the Windows child over real pipes."""
import argparse
import struct
import subprocess
import threading
from pathlib import Path

GET_CAPS, CREATE, UNREF, GET, PUT, SUBMIT, BUSY, INIT, GET_CAPS2, PING, VERSION = range(1, 12)
BGRA8, RENDER_TARGET, TEXTURE_2D = 1, 2, 2
SAMPLER_VIEW, CUSTOM = 8, 1 << 17
SET_SUBCTX, CREATE_SUBCTX, DESTROY_SUBCTX = 28, 29, 30
CREATE_OBJECT, DESTROY_OBJECT, FRAMEBUFFER, CLEAR, COPY = 1, 3, 5, 7, 17
SURFACE, SHADER = 8, 4
RED = bytes.fromhex('0000ffff')
BLUE = bytes.fromhex('ff000000')


def require(condition, detail):
    if not condition:
        raise AssertionError(detail)


def words(*values):
    return struct.pack(f'<{len(values)}I', *values)


def frame(op, *payload):
    return words(len(payload), op, *payload)


def init():
    label = b'local-vtest\0'
    return words(len(label), INIT) + label


def resource(handle, width=16, height=12, bind=RENDER_TARGET):
    return frame(CREATE, handle, TEXTURE_2D, BGRA8, bind, width, height, 1, 1, 0, 0)


def transfer(op, handle, x, y, width, height, stride=0, data=None):
    effective_stride = stride if stride and height > 1 else width * 4
    size = effective_stride * height
    fields = (handle, 0, stride, 0, x, y, 0, width, height, 1, size)
    if op == PUT:
        require(data is not None and len(data) == size, 'fixture upload size')
        return words(len(fields) + len(data) // 4, op, *fields) + data
    return frame(op, *fields)


def command(op, kind, *payload):
    return ((len(payload) << 16) | (kind << 8) | op, *payload)


def submit(*commands):
    return frame(SUBMIT, *(word for item in commands for word in item))


def surface(handle, texture, kind=SURFACE):
    return command(CREATE_OBJECT, kind, handle, texture, BGRA8, 0, 0)


def clear(red, green, blue, alpha):
    rgba = struct.unpack('<4I', struct.pack('<4f', red, green, blue, alpha))
    return command(CLEAR, 0, 4, *rgba, 0, 0, 0)


def read_exact(pipe, count):
    output = bytearray()
    while len(output) < count:
        chunk = pipe.read(count - len(output))
        require(chunk, f'pipe closed after {len(output)} of {count} bytes')
        output.extend(chunk)
    return bytes(output)


def read_capset(pipe, capset, size):
    require(read_exact(pipe, 8) == words(size + 1, capset), f'capset {capset} legacy header')
    data = read_exact(pipe, size)
    require(struct.unpack_from('<I', data)[0] == capset, f'capset {capset} version')
    sampler = struct.unpack_from('<16I', data, 4)
    render = struct.unpack_from('<16I', data, 68)
    bgra_only = (1 << BGRA8,) + (0,) * 15
    require(render == bgra_only and sampler in ((0,) * 16, bgra_only), 'filtered BGRA8 format mask')
    require(struct.unpack_from('<I', data, 280)[0] == 1, 'filtered color target count')
    return sampler == bgra_only


def dialogue(child):
    def send(message):
        remaining = memoryview(message)
        while remaining:
            count = child.stdin.write(remaining)
            require(count, 'pipe closed while writing')
            remaining = remaining[count:]

    def expect(data, reason):
        require(read_exact(child.stdout, len(data)) == data, reason)

    # Exercise fragmentation, pipelining, and replies before stdin closes.
    greeting = init()
    for segment in (greeting[:3], greeting[3:9], greeting[9:]):
        send(segment)
    send(frame(PING) + frame(BUSY, 0, 0))
    expect(words(0, PING, 1, BUSY, 0), 'vtest ping and dummy busy reply')
    send(frame(VERSION, 4) + frame(GET_CAPS2) + frame(GET_CAPS))
    expect(words(1, VERSION, 0), 'Mesa protocol 4 request downgraded to vtest 0')
    sampler = read_capset(child.stdout, 2, 1408)
    require(read_capset(child.stdout, 1, 308) == sampler, 'consistent BGRA8 sampling capability')

    send(resource(1) + resource(2, 8, 6) + submit(surface(1, 1), command(FRAMEBUFFER, 0, 1, 0, 1), clear(1, 0, 0, 1)))
    send(frame(BUSY, 1, 1) + transfer(GET, 1, 0, 0, 16, 12))
    expect(words(1, BUSY, 0), 'render fence retired')
    expect(RED * (16 * 12), 'first VirGL framebuffer clear readback')

    send(submit(clear(0, 0, 1, 0)) + transfer(GET, 1, 0, 0, 16, 12))
    expect(BLUE * (16 * 12), 'second VirGL framebuffer clear readback')

    # Copy part of the cleared texture to a different position in a fresh resource.
    copy = command(COPY, 0, 2, 0, 1, 2, 0, 1, 0, 2, 3, 0, 4, 3, 1)
    send(submit(copy) + transfer(GET, 2, 0, 0, 8, 6, stride=40))
    expected = bytearray(40 * 6)
    for y in range(2, 5):
        expected[y * 40 + 4:y * 40 + 20] = BLUE * 4
    expect(expected, 'rendered region copy, unchanged pixels and zero row padding')

    pattern = bytes.fromhex('182838ff 41516102 708090ff a0b0c0ff d0e0f004 112233ff')
    send(transfer(PUT, 2, 2, 1, 3, 2, stride=16, data=pattern[:12] + b'\xa5' * 4 + pattern[12:] + b'\xa5' * 4))
    send(transfer(GET, 2, 2, 1, 3, 2) + transfer(GET, 2, 2, 1, 3, 1, stride=32))
    expect(pattern + pattern[:12], 'padded upload, tight download and one-row stride')

    send(submit(command(FRAMEBUFFER, 0, 0, 0), command(DESTROY_OBJECT, SURFACE, 1)) + frame(UNREF, 1) + frame(UNREF, 2))
    send(resource(1, 1, 1) + transfer(GET, 1, 0, 0, 1, 1) + frame(UNREF, 1))
    expect(bytes(4), 'reused resource ID gets newly initialized pixels')
    child.stdin.close()
    require(child.stdout.read() == b'', 'stdout contained diagnostics or unexpected bytes')


def verify_live(executable):
    with subprocess.Popen([executable, '--stdio'], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, cwd=executable.parent, bufsize=0) as child:
        errors, diagnostics = [], []

        def drive():
            try:
                dialogue(child)
            except Exception as exc:
                errors.append(exc)

        tester = threading.Thread(target=drive, daemon=True)
        drain = threading.Thread(target=lambda: diagnostics.append(child.stderr.read()), daemon=True)
        drain.start()
        tester.start()
        tester.join(20)
        if tester.is_alive():
            child.kill()
            tester.join(2)
            raise TimeoutError('live vtest dialogue stalled')
        if errors and child.poll() is None:
            child.kill()
        code = child.wait(timeout=5)
        drain.join(5)
        log = b''.join(diagnostics).decode(errors='replace')
        require(code == 0 and not errors, f'vtest child exit={code}, errors={errors}, stderr={log}')
        require('WGL hardware renderer=' in log and 'gl=' in log, f'missing GPU evidence: {log}')
        print(log.strip())
    print('PASS vtest 0 capsets, two 192-pixel GPU frames, region copy, uploads, padding and resource reuse')


def mesa_fence(handle, width=8):
    return frame(CREATE, handle, 0, 64, CUSTOM, width, 1, 1, 0, 0, 0)


def mesa_begin():
    return submit(command(CREATE_SUBCTX, 0, 1), command(SET_SUBCTX, 0, 1),
                  surface(9, 7), command(FRAMEBUFFER, 0, 1, 0, 9), clear(0.25, 0.5, 0.75, 1))


def verify_mesa_2d(executable):
    wire = init() + resource(7, 16, 16, RENDER_TARGET | SAMPLER_VIEW) + mesa_begin()
    wire += mesa_fence(8) + frame(BUSY, 8, 1) + transfer(GET, 7, 0, 0, 16, 16, stride=64)
    wire += submit(command(SET_SUBCTX, 0, 1), clear(1, 0, 0, 1))
    wire += frame(BUSY, 8, 0) + transfer(GET, 7, 0, 0, 16, 16, stride=64)
    wire += submit(command(SET_SUBCTX, 0, 1), command(DESTROY_SUBCTX, 0, 1))
    wire += frame(UNREF, 7) + frame(UNREF, 8)
    child = subprocess.run([executable, '--stdio'], input=wire, capture_output=True,
                           cwd=executable.parent, timeout=15)
    require(child.returncode == 0, f'Mesa subcontext failed {child.stderr!r}')
    expected = words(1, BUSY, 0) + bytes.fromhex('bf8040ff') * 256 + words(1, BUSY, 0) + RED * 256
    require(child.stdout == expected, 'Mesa two clears, subcontext transitions and fence snapshot')
    print('PASS Mesa 2D subcontext, fence token and two GPU readbacks')


def verify_rejections(executable):
    full = init()
    create = resource(1)
    bound = create + submit(surface(1, 1), command(FRAMEBUFFER, 0, 1, 0, 1))
    mesa = full + resource(7) + mesa_begin()
    token = mesa + mesa_fence(8)
    invalid_op = 'unsupported or invalid VirGL instruction'
    cases = (
        ('first request', frame(PING), 'first request must be CREATE_RENDERER'),
        ('partial header', words(0)[:3], 'truncated request'),
        ('oversized label', words(65, INIT), 'invalid CREATE_RENDERER label length'),
        ('label terminator', words(4, INIT) + b'\x00a\x00\x00', 'invalid CREATE_RENDERER label terminator'),
        ('duplicate initialization', full + full, 'unsupported vtest opcode'),
        ('unsupported resource blob', full + frame(18), 'unsupported vtest opcode'),
        ('capset length mismatch', full + frame(GET_CAPS, 0), 'invalid vtest request length'),
        ('large resource dimension', full + resource(1, 1025), 'unsupported resource shape'),
        ('shared resource', full + resource(1, bind=RENDER_TARGET | (1 << 20)), 'unsupported resource shape'),
        ('duplicate resource', full + create + create, 'invalid or duplicate resource ID'),
        ('resource count', full + b''.join(resource(i, 1, 1) for i in range(1, 18)), 'live resource budget exceeded'),
        ('resource still attached', full + bound + frame(UNREF, 1), 'resource still referenced'),
        ('stale resource', full + create + frame(UNREF, 1) + transfer(GET, 1, 0, 0, 1, 1), 'transfer rectangle or resource out of range'),
        ('out-of-bounds GET', full + create + transfer(GET, 1, 15, 0, 2, 1), 'transfer rectangle or resource out of range'),
        ('incorrect stride', full + create + frame(GET, 1, 0, 3, 0, 0, 0, 0, 1, 1, 1, 4), 'invalid transfer stride'),
        ('incorrect byte count', full + create + frame(GET, 1, 0, 0, 0, 0, 0, 0, 1, 1, 1, 5), 'inconsistent transfer byte count'),
        ('truncated PUT', full + create + transfer(PUT, 1, 0, 0, 1, 1, data=RED)[:-1], 'truncated request'),
        ('oversized SUBMIT', full + words(4097, SUBMIT), 'invalid SUBMIT_CMD length'),
        ('incomplete VirGL instruction', full + frame(SUBMIT, (5 << 16) | CREATE_OBJECT), 'truncated VirGL instruction'),
        ('unsupported shader instruction', full + create + submit(surface(1, 1), surface(2, 1, kind=SHADER)), 'unsupported or invalid VirGL instruction'),
        ('unbound CLEAR', full + submit(clear(1, 0, 0, 1)), 'unsupported or invalid VirGL instruction'),
        ('sampler without target', full + resource(1, bind=SAMPLER_VIEW), 'unsupported resource shape'),
        ('unpaired subcontext', full + submit(command(CREATE_SUBCTX, 0, 1)), invalid_op),
        ('subcontext switch', mesa + submit(command(SET_SUBCTX, 0, 2)), invalid_op),
        ('duplicate subcontext', mesa + mesa_begin(), invalid_op),
        ('subcontext after root rendering', full + bound + mesa_begin(), invalid_op),
        ('work after subcontext destruction', mesa + submit(command(DESTROY_SUBCTX, 0, 1)) + frame(PING), 'request after subcontext destruction'),
        ('draw after subcontext', mesa + submit(command(8, 0)), invalid_op),
        ('shader after subcontext', mesa + submit(surface(3, 7, kind=SHADER)), invalid_op),
        ('fence without submission', full + mesa_fence(2), 'invalid Mesa fence token'),
        ('fence wrong size', mesa + mesa_fence(2, 16), 'invalid Mesa fence token'),
        ('fence as color target', token + submit(surface(3, 8)), invalid_op),
        ('read from fence', token + transfer(GET, 8, 0, 0, 1, 1), 'transfer rectangle or resource out of range'),
        ('upload to fence', token + transfer(PUT, 8, 0, 0, 1, 1, data=RED), 'transfer rectangle or resource out of range'),
        ('fences count toward resource limit', mesa + b''.join(mesa_fence(i) for i in range(8, 24)), 'live resource budget exceeded'),
        ('out-of-range CLEAR color', full + bound + submit(clear(2, 0, 0, 1)), 'unsupported or invalid VirGL instruction'),
        ('instruction count', full + submit(*([command(0, 0)] * 129)), 'VirGL instruction count exceeded'),
        ('busy wait flags', full + frame(BUSY, 0, 2), 'invalid busy-wait resource or flags'),
        ('request count', full + frame(PING) * 1024, 'request count exceeded'),
    )
    for label, wire, diagnostic in cases:
        child = subprocess.run([executable, '--stdio'], input=wire, capture_output=True,
                               cwd=executable.parent, timeout=15)
        stderr = child.stderr.decode(errors='replace')
        require(child.returncode == 65 and diagnostic in stderr, f'{label}: exit={child.returncode}, stderr={stderr!r}')
        expected = words(0, PING) * 1023 if label == 'request count' else b''
        require(child.stdout == expected, f'{label}: unexpected reply bytes={len(child.stdout)}')
        print(f'PASS rejected {label}')

    child = subprocess.run([executable], input=init(), capture_output=True, cwd=executable.parent, timeout=5)
    require(child.returncode == 64 and not child.stdout and b'usage:' in child.stderr, 'explicit opt-in')
    child = subprocess.run([executable, '--stdio'], stdin=subprocess.DEVNULL, capture_output=True,
                           cwd=executable.parent, timeout=5)
    require(child.returncode == 64 and not child.stdout and b'inherited' in child.stderr, 'non-pipe input rejected')
    child = subprocess.run([executable, '--stdio'], input=b'', capture_output=True,
                           cwd=executable.parent, timeout=5)
    require(child.returncode == 0 and not child.stdout and not child.stderr, 'empty connection exits without opening WGL')
    print('PASS explicit opt-in, pipe-only transport and frame-boundary EOF')


def verify_deadline(executable):
    with subprocess.Popen([executable, '--stdio'], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, cwd=executable.parent) as child:
        try:
            child.stdin.write(init() + frame(PING))
            child.stdin.flush()
            require(read_exact(child.stdout, 8) == words(0, PING), 'deadline fixture reached open GPU session')
            code = child.wait(timeout=20)
            log = child.stderr.read().decode(errors='replace')
            require(code == 75 and 'deadline exceeded' in log and 'owner did not unwind' not in log, log)
        finally:
            if child.poll() is None:
                child.kill()
    print('PASS idle pipe deadline cancels blocked input and unwinds the WGL owner')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('exe', type=Path)
    parser.add_argument('--deadline', action='store_true', help='also verify the 15-second idle deadline')
    args = parser.parse_args()
    executable = args.exe.resolve(strict=True)
    verify_live(executable)
    verify_mesa_2d(executable)
    verify_rejections(executable)
    if args.deadline:
        verify_deadline(executable)


if __name__ == '__main__':
    main()
