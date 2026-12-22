# SPDX-License-Identifier: GPL-2.0-or-later
"""A Linux Wayland client exercising the real socket, SCM_RIGHTS and shared-buffer lifecycle."""
import array
from collections import deque
import mmap
import os
from pathlib import Path
import select
import socket
import struct
import time

WIDTH, HEIGHT = 420, 260
COLORS = (0xFFDE3818, 0xFF16AA65, 0xFF1838DE)
STATE = Path('/run/chrix-g7-window.state')
INPUT = Path('/run/chrix-g7-window.input')


def words(*args):
    return struct.pack(f'<{len(args)}I', *args)


def text(value):
    value = value.encode() + b'\0'
    return words(len(value)) + value + bytes(-len(value) % 4)


class Client:
    def __init__(self, connection):
        self.connection = connection
        self.fds = deque()

    def send(self, obj, op, body=b'', fd=None):
        message = words(obj, (len(body) + 8) * 65536 + op) + body
        if fd is None:
            self.connection.sendall(message)
            return
        sent = self.connection.sendmsg([message], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array('i', [fd]))])
        self.connection.sendall(message[sent:])

    def read(self, count):
        data = bytearray()
        while len(data) < count:
            incoming, ancillary, flags, _ = self.connection.recvmsg(count - len(data), socket.CMSG_SPACE(4 * 4))
            for level, kind, descriptors in ancillary:
                if (level, kind) == (socket.SOL_SOCKET, socket.SCM_RIGHTS):
                    self.fds.extend(array.array('i', descriptors))
            if flags & socket.MSG_CTRUNC:
                raise RuntimeError('truncated Wayland ancillary data')
            if not incoming:
                raise ConnectionError('Linux Wayland socket closed')
            data.extend(incoming)
        return data

    def event(self):
        obj, header = struct.unpack('<II', self.read(8))
        return obj, header & 65535, self.read((header >> 16) - 8)

    def session(self, epoch):
        self.send(1, 1, words(2))  # get_registry
        self.send(1, 0, words(3))  # sync
        globals_ = {}
        while True:
            obj, op, data = self.event()
            if obj == 3:
                break
            if (obj, op) == (2, 0):
                name, length = struct.unpack_from('<II', data)
                interface = data[8:8 + length - 1].decode()
                globals_[interface] = (name, struct.unpack_from('<I', data, 8 + ((length + 3) & ~3))[0])
        bindings = [('wl_compositor', 4, 4), ('wl_shm', 5, 1), ('xdg_wm_base', 6, 3), ('wl_seat', 7, 7)]
        clipboard = 'wl_data_device_manager' in globals_
        if clipboard:
            bindings.append(('wl_data_device_manager', 15, 3))
        for interface, obj, wanted in bindings:
            name, version = globals_[interface]
            self.send(2, 0, words(name) + text(interface) + words(min(version, wanted), obj))
        if clipboard:
            self.send(15, 1, words(16, 7))
        self.send(7, 1, words(8))  # keyboard
        self.send(7, 0, words(9))  # pointer
        self.send(4, 0, words(10))
        self.send(6, 2, words(11, 10))
        self.send(11, 1, words(12))
        self.send(12, 2, text(f'G7 Linux probe {epoch}'))
        self.send(12, 3, text('chrix-g7-probe'))
        self.send(10, 6)
        pixel_fd = os.memfd_create('chrix-g7-pixels', os.MFD_CLOEXEC)
        size = WIDTH * HEIGHT * 4
        try:
            os.ftruncate(pixel_fd, size)
            with mmap.mmap(pixel_fd, size) as pixels:
                for y in range(HEIGHT):
                    row = b''.join(words(COLORS[(x // 140 + y // 130 + epoch) % 3]) for x in range(WIDTH))
                    pixels[y * WIDTH * 4:(y + 1) * WIDTH * 4] = row
            self.send(5, 0, words(13, size), pixel_fd)
            self.send(13, 0, words(14, 0, WIDTH, HEIGHT, WIDTH * 4, 1))
            self.send(13, 1)  # buffer keeps the backing FD alive
        finally:
            os.close(pixel_fd)
        attached = False
        selection_offered = False
        while True:
            obj, op, data = self.event()
            if (obj, op) == (6, 0):
                self.send(6, 3, data)
            elif (obj, op) == (8, 0):
                keymap = self.fds.popleft()
                try:
                    assert b'xkb_keymap' in os.read(keymap, 65536)
                finally:
                    os.close(keymap)
            elif (obj, op) == (11, 0):
                self.send(11, 4, data)
                if not attached:
                    self.send(10, 1, words(14, 0, 0))
                    self.send(10, 9, words(0, 0, WIDTH, HEIGHT))
                    self.send(10, 6)
                    attached = True
            elif (obj, op) == (14, 0):
                STATE.write_text(f'{os.getpid()} {epoch}\n')
            elif (obj, op) in ((8, 3), (9, 3), (9, 4)):
                args = struct.unpack(f'<{len(data) // 4}I', data)
                with INPUT.open('a') as events:
                    print(epoch, obj, op, *args[2:], file=events)
                if clipboard and (obj, op) == (8, 3) and args[2:] == (63, 1) and not selection_offered:
                    selection_offered = True
                    self.send(15, 0, words(17))
                    self.send(17, 0, text('text/plain;charset=utf-8'))
                    self.send(16, 1, words(17, args[0]))
                    self.send(1, 0, words(18))
            elif (obj, op) == (18, 0):
                Path('/run/chrix-g7-window.selection').write_text(str(epoch))
            elif (obj, op) == (17, 1):
                sink = self.fds.popleft()
                try:
                    os.write(sink, 'G7 客体文本'.encode())
                finally:
                    os.close(sink)
            elif (obj, op) == (16, 5):
                offer, = struct.unpack('<I', data)
                if offer:
                    self.paste(offer)
            elif (obj, op) == (12, 1):
                return True
            elif (obj, op) == (1, 0):
                raise RuntimeError('display protocol error')

    def paste(self, offer):
        reader, writer = os.pipe2(os.O_CLOEXEC | os.O_NONBLOCK)
        try:
            self.send(offer, 1, text('text/plain;charset=utf-8'), writer)
        finally:
            os.close(writer)
        try:
            result = bytearray()
            while select.select([reader], [], [], 5)[0]:
                chunk = os.read(reader, 4096)
                if not chunk:
                    Path('/run/chrix-g7-window.paste').write_bytes(result)
                    return
                result.extend(chunk)
            raise RuntimeError('clipboard sink did not receive EOF')
        finally:
            os.close(reader)
            self.send(offer, 2)

    def close(self):
        while self.fds:
            os.close(self.fds.popleft())


def main():
    target = Path(os.environ['XDG_RUNTIME_DIR']) / os.environ['WAYLAND_DISPLAY']
    epoch = 0
    while True:
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
                connection.connect(os.fspath(target))
                client = Client(connection)
                try:
                    if client.session(epoch + 1):
                        return
                finally:
                    client.close()
        except OSError:
            if STATE.is_file():
                epoch = int(STATE.read_text().split()[1])
            time.sleep(0.15)


if __name__ == '__main__':
    main()
