# SPDX-License-Identifier: GPL-2.0-or-later
"""Automated F1.2 regression: FUSE userspace ecosystem matrix + multicore CLI/SDK/MCP guidance & flow control.

Part A (Guest FUSE Matrix inside isolated Chrix VM):
  F1. /dev/fuse (10:229, mode 0666), /proc/filesystems (fuse/fuseblk/fusectl/overlay/squashfs),
      fusermount3 (setuid 4755), libfuse3.so.4, unprivileged `mio` direct /dev/fuse open & `unshare -Ur -m`.
  F2. Unprivileged `mio` full read-write FUSE v7 userspace filesystem via `fusermount3` (SCM_RIGHTS):
      mkdir, create, 192 KiB multi-page binary write/read SHA-256, truncate, rename, symlink/readlink,
      readdir, statvfs, unlink, rmdir, clean `fusermount3 -u` unmount with zero /proc/mounts residue.
  F3. AppImage Type-2 embedded SquashFS read-only FUSE mount (`fusermount3 -o ro,subtype=appimage`):
      build real SquashFS with `mksquashfs`, embed after stub header, mount read-only as `mio`,
      directly `execve` <mnt>/AppRun from FUSE mount verifying embedded 64 KiB payload SHA-256,
      verify writes fail with EROFS (30), and cleanly unmount.
  F4. Rootless container read-only FUSE layer (`unshare -Ur -m` mounting kernel `fuse` directly as `mio`
      without setuid helper) + writable `overlayfs` stacked over the FUSE RO lower (lower read,
      copy-up write preserving immutable lower, new upper file, whiteout delete, clean unmount).
  F5. Abnormal FUSE daemon crash (`SIGKILL` while mounted): verify immediate ENOTCONN (107) without hang,
      clean `fusermount3 -u -z` detach clearing /proc/mounts, and immediate clean remount at same path.

Part B (Host Multicore Topology Recommendations & Flow Control across CLI, MCP, Python SDK, Node SDK):
  M1. `chrix host-info`: dynamic CpuTopology + MulticoreGuidance + FlowControl (admission slots & caps).
  M2. `chrix create` / `configure` / `list`: backward-compatible default 1c preserved, additive hints,
      opt-in `--cpus auto --ram auto` resolved from host topology & RAM, live `start --cpus auto` verified via `nproc`.
  M3. MCP `host_capabilities`, `guest_session` status flow-control metrics, backward-compatible scoped
      `environments_list`, and live concurrency backpressure (-32029 on 9th concurrent call + -32602 duplicate id).
  M4. Python SDK (`sdk/python/chrix.py`) & Node/JS SDK (`sdk/js/chrix.mjs`) parity checks.
"""
import argparse
import json
import os
from pathlib import Path
import queue
import shutil
import subprocess
import sys
import threading
import time

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / 'sdk/python')]
from chrix import Runtime, ChrixError, RateLimited  # noqa: E402


def need(cond, msg):
    if not cond:
        raise AssertionError(msg)


GUEST_FUSE_MATRIX_SCRIPT = r'''#!/usr/bin/env python3
import array
import ctypes
import errno
import hashlib
import json
import os
import signal
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time

FUSE_LOOKUP = 1
FUSE_FORGET = 2
FUSE_GETATTR = 3
FUSE_SETATTR = 4
FUSE_READLINK = 5
FUSE_SYMLINK = 6
FUSE_MKDIR = 9
FUSE_UNLINK = 10
FUSE_RMDIR = 11
FUSE_RENAME = 12
FUSE_OPEN = 14
FUSE_READ = 15
FUSE_WRITE = 16
FUSE_STATFS = 17
FUSE_RELEASE = 18
FUSE_FSYNC = 20
FUSE_GETXATTR = 22
FUSE_LISTXATTR = 23
FUSE_FLUSH = 25
FUSE_INIT = 26
FUSE_OPENDIR = 27
FUSE_READDIR = 28
FUSE_RELEASEDIR = 29
FUSE_ACCESS = 34
FUSE_CREATE = 35
FUSE_DESTROY = 38
FUSE_BATCH_FORGET = 42
FUSE_RENAME2 = 45

FATTR_MODE = 1 << 0
FATTR_SIZE = 1 << 3

DT_DIR = 4
DT_REG = 8
DT_LNK = 10

MS_RDONLY = 1
MS_NOSUID = 2
MS_NODEV = 4


def pack_attr(ino, mode, size, nlink, uid, gid, blocks=None):
    if blocks is None:
        blocks = (size + 511) // 512
    now = int(time.time())
    return struct.pack(
        '<QQQQQQIIIIIIIIII',
        ino, size, blocks, now, now, now, 0, 0, 0,
        mode, nlink, uid, gid, 0, 4096, 0,
    )


def reply_hdr(unique, err=0, body=b''):
    return struct.pack('<IiQ', 16 + len(body), err, unique) + body


class MemFuseFS:
    """Self-contained FUSE v7 userspace filesystem supporting RW or RO (directory-backed) modes."""

    def __init__(self, readonly=False, uid=None, gid=None):
        self.readonly = readonly
        self.uid = os.getuid() if uid is None else uid
        self.gid = os.getgid() if gid is None else gid
        self.next_ino = 2
        self.nodes = {
            1: {'ino': 1, 'mode': stat.S_IFDIR | (0o555 if readonly else 0o755), 'children': {}, 'data': b'', 'target': b'', 'nlink': 2},
        }
        self.lock = threading.Lock()
        self.init_version = None
        self.ops = {}

    def populate_from_dir(self, src_dir):
        def walk(parent_ino, cur_path):
            for name in sorted(os.listdir(cur_path)):
                full = os.path.join(cur_path, name)
                st = os.lstat(full)
                ino = self.next_ino
                self.next_ino += 1
                bname = name.encode('utf-8')
                if stat.S_ISDIR(st.st_mode):
                    mode = stat.S_IFDIR | (st.st_mode & 0o777)
                    self.nodes[ino] = {'ino': ino, 'mode': mode, 'children': {}, 'data': b'', 'target': b'', 'nlink': 2}
                    self.nodes[parent_ino]['children'][bname] = ino
                    self.nodes[parent_ino]['nlink'] += 1
                    walk(ino, full)
                elif stat.S_ISLNK(st.st_mode):
                    tgt = os.readlink(full).encode('utf-8')
                    self.nodes[ino] = {'ino': ino, 'mode': stat.S_IFLNK | 0o777, 'children': {}, 'data': b'', 'target': tgt, 'nlink': 1}
                    self.nodes[parent_ino]['children'][bname] = ino
                elif stat.S_ISREG(st.st_mode):
                    data = open(full, 'rb').read()
                    mode = stat.S_IFREG | (st.st_mode & 0o777)
                    self.nodes[ino] = {'ino': ino, 'mode': mode, 'children': {}, 'data': data, 'target': b'', 'nlink': 1}
                    self.nodes[parent_ino]['children'][bname] = ino
        walk(1, src_dir)

    def _attr(self, node):
        size = len(node['target']) if stat.S_ISLNK(node['mode']) else len(node['data'])
        return pack_attr(node['ino'], node['mode'], size, node['nlink'], self.uid, self.gid)

    def _entry_out(self, node):
        return struct.pack('<QQQQII', node['ino'], 1, 1, 1, 0, 0) + self._attr(node)

    def _attr_out(self, node):
        return struct.pack('<QII', 1, 0, 0) + self._attr(node)

    def serve_loop(self, fd, stop_event):
        while not stop_event.is_set():
            try:
                req = os.read(fd, 135168)
            except OSError:
                break
            if len(req) < 40:
                break
            length, opcode, unique, nodeid, uid, gid, pid, pad = struct.unpack_from('<IIQQIIII', req, 0)
            self.ops[opcode] = self.ops.get(opcode, 0) + 1
            if opcode in (FUSE_FORGET, FUSE_BATCH_FORGET):
                continue
            try:
                resp = self._handle(opcode, unique, nodeid, req[40:length])
            except Exception:
                resp = reply_hdr(unique, -errno.EIO)
            if resp is not None:
                try:
                    os.write(fd, resp)
                except OSError as e:
                    if e.errno == errno.ENOENT:
                        continue
                    break
            if opcode == FUSE_DESTROY:
                break

    def _handle(self, op, uniq, nodeid, payload):
        with self.lock:
            if op == FUSE_INIT:
                maj, minv, max_ra, flags_in = struct.unpack_from('<IIII', payload, 0)
                self.init_version = f'{maj}.{minv}'
                body = struct.pack('<IIIIHHIIHH32x', 7, 31, max_ra, 0, 16, 12, 131072, 1, 32, 0)
                return reply_hdr(uniq, 0, body)

            if op == FUSE_DESTROY:
                return reply_hdr(uniq, 0)

            if op == FUSE_STATFS:
                body = struct.pack('<QQQQQIIII24x', 1024, 512, 512, 1024, 1024 - len(self.nodes), 4096, 255, 4096, 0)
                return reply_hdr(uniq, 0, body)

            node = self.nodes.get(nodeid)
            if node is None:
                return reply_hdr(uniq, -errno.ENOENT)

            if op == FUSE_GETATTR:
                return reply_hdr(uniq, 0, self._attr_out(node))

            if op == FUSE_LOOKUP:
                name = payload.split(b'\x00', 1)[0]
                cid = node['children'].get(name)
                if cid is None:
                    return reply_hdr(uniq, -errno.ENOENT)
                return reply_hdr(uniq, 0, self._entry_out(self.nodes[cid]))

            if op == FUSE_OPENDIR:
                return reply_hdr(uniq, 0, struct.pack('<QII', nodeid, 0, 0))

            if op == FUSE_READDIR:
                fh, offset, size = struct.unpack_from('<QQI', payload, 0)
                entries = [(nodeid, DT_DIR, b'.'), (1, DT_DIR, b'..')]
                for name, cid in sorted(node['children'].items()):
                    c = self.nodes[cid]
                    dt = DT_DIR if stat.S_ISDIR(c['mode']) else (DT_LNK if stat.S_ISLNK(c['mode']) else DT_REG)
                    entries.append((cid, dt, name))
                out = bytearray()
                for idx, (ino, dt, name) in enumerate(entries, start=1):
                    if idx <= offset:
                        continue
                    ent = struct.pack('<QQII', ino, idx, len(name), dt) + name
                    pad_len = (-len(ent)) & 7
                    ent += b'\x00' * pad_len
                    if len(out) + len(ent) > size:
                        break
                    out.extend(ent)
                return reply_hdr(uniq, 0, bytes(out))

            if op in (FUSE_RELEASEDIR, FUSE_FLUSH, FUSE_RELEASE, FUSE_FSYNC, FUSE_ACCESS):
                return reply_hdr(uniq, 0)

            if op == FUSE_OPEN:
                flags = struct.unpack_from('<I', payload, 0)[0]
                if self.readonly and (flags & (os.O_WRONLY | os.O_RDWR | os.O_TRUNC)):
                    return reply_hdr(uniq, -errno.EROFS)
                return reply_hdr(uniq, 0, struct.pack('<QII', nodeid, 0, 0))

            if op == FUSE_READ:
                fh, offset, size = struct.unpack_from('<QQI', payload, 0)
                chunk = node['data'][offset:offset + size]
                return reply_hdr(uniq, 0, chunk)

            if op == FUSE_READLINK:
                if not stat.S_ISLNK(node['mode']):
                    return reply_hdr(uniq, -errno.EINVAL)
                return reply_hdr(uniq, 0, node['target'])

            if op == FUSE_GETXATTR:
                return reply_hdr(uniq, -errno.ENODATA)
            if op == FUSE_LISTXATTR:
                return reply_hdr(uniq, -errno.EOPNOTSUPP)

            if op in (FUSE_CREATE, FUSE_WRITE, FUSE_SETATTR, FUSE_MKDIR, FUSE_SYMLINK, FUSE_UNLINK, FUSE_RMDIR, FUSE_RENAME, FUSE_RENAME2):
                if self.readonly:
                    return reply_hdr(uniq, -errno.EROFS)

            if op == FUSE_CREATE:
                flags, mode, umask, open_flags = struct.unpack_from('<IIII', payload, 0)
                name = payload[16:].split(b'\x00', 1)[0]
                cid = node['children'].get(name)
                if cid is None:
                    cid = self.next_ino
                    self.next_ino += 1
                    self.nodes[cid] = {'ino': cid, 'mode': stat.S_IFREG | (mode & 0o777), 'children': {}, 'data': b'', 'target': b'', 'nlink': 1}
                    node['children'][name] = cid
                child = self.nodes[cid]
                return reply_hdr(uniq, 0, self._entry_out(child) + struct.pack('<QII', cid, 0, 0))

            if op == FUSE_WRITE:
                fh, offset, size = struct.unpack_from('<QQI', payload, 0)
                wdata = payload[40:40 + size]
                cur = bytearray(node['data'])
                end = offset + len(wdata)
                if end > len(cur):
                    cur.extend(b'\x00' * (end - len(cur)))
                cur[offset:end] = wdata
                node['data'] = bytes(cur)
                return reply_hdr(uniq, 0, struct.pack('<II', len(wdata), 0))

            if op == FUSE_SETATTR:
                valid = struct.unpack_from('<I', payload, 0)[0]
                new_size = struct.unpack_from('<Q', payload, 16)[0]
                new_mode = struct.unpack_from('<I', payload, 68)[0]
                if valid & FATTR_SIZE:
                    cur = node['data']
                    if new_size < len(cur):
                        node['data'] = cur[:new_size]
                    elif new_size > len(cur):
                        node['data'] = cur + b'\x00' * (new_size - len(cur))
                if valid & FATTR_MODE:
                    node['mode'] = stat.S_IFMT(node['mode']) | (new_mode & 0o7777)
                return reply_hdr(uniq, 0, self._attr_out(node))

            if op == FUSE_MKDIR:
                mode, umask = struct.unpack_from('<II', payload, 0)
                name = payload[8:].split(b'\x00', 1)[0]
                if name in node['children']:
                    return reply_hdr(uniq, -errno.EEXIST)
                cid = self.next_ino
                self.next_ino += 1
                self.nodes[cid] = {'ino': cid, 'mode': stat.S_IFDIR | (mode & 0o777), 'children': {}, 'data': b'', 'target': b'', 'nlink': 2}
                node['children'][name] = cid
                node['nlink'] += 1
                return reply_hdr(uniq, 0, self._entry_out(self.nodes[cid]))

            if op == FUSE_SYMLINK:
                parts = payload.split(b'\x00')
                name, target = parts[0], parts[1]
                if name in node['children']:
                    return reply_hdr(uniq, -errno.EEXIST)
                cid = self.next_ino
                self.next_ino += 1
                self.nodes[cid] = {'ino': cid, 'mode': stat.S_IFLNK | 0o777, 'children': {}, 'data': b'', 'target': target, 'nlink': 1}
                node['children'][name] = cid
                return reply_hdr(uniq, 0, self._entry_out(self.nodes[cid]))

            if op == FUSE_UNLINK:
                name = payload.split(b'\x00', 1)[0]
                cid = node['children'].pop(name, None)
                if cid is None:
                    return reply_hdr(uniq, -errno.ENOENT)
                self.nodes[cid]['nlink'] = max(0, self.nodes[cid]['nlink'] - 1)
                return reply_hdr(uniq, 0)

            if op == FUSE_RMDIR:
                name = payload.split(b'\x00', 1)[0]
                cid = node['children'].get(name)
                if cid is None:
                    return reply_hdr(uniq, -errno.ENOENT)
                if self.nodes[cid]['children']:
                    return reply_hdr(uniq, -errno.ENOTEMPTY)
                del node['children'][name]
                node['nlink'] = max(2, node['nlink'] - 1)
                return reply_hdr(uniq, 0)

            if op in (FUSE_RENAME, FUSE_RENAME2):
                newdir = struct.unpack_from('<Q', payload, 0)[0]
                rest = payload[16:] if op == FUSE_RENAME2 else payload[8:]
                parts = rest.split(b'\x00')
                oldname, newname = parts[0], parts[1]
                cid = node['children'].pop(oldname, None)
                if cid is None:
                    return reply_hdr(uniq, -errno.ENOENT)
                self.nodes[newdir]['children'][newname] = cid
                return reply_hdr(uniq, 0)

            return reply_hdr(uniq, -errno.ENOSYS)


def fusermount_open(mnt, opts):
    s1, s2 = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    os.set_inheritable(s2.fileno(), True)
    env = dict(os.environ, _FUSE_COMMFD=str(s2.fileno()))
    p = subprocess.Popen(
        ['fusermount3', '-o', opts, '--', mnt],
        env=env, pass_fds=(s2.fileno(),),
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    s2.close()
    msg, anc, flags, addr = s1.recvmsg(64, socket.CMSG_SPACE(4))
    s1.close()
    out, err = p.communicate(timeout=15)
    if p.returncode != 0:
        raise RuntimeError(f'fusermount3 failed rc={p.returncode}: {err.decode(errors="replace")}')
    for lvl, typ, data in anc:
        if lvl == socket.SOL_SOCKET and typ == socket.SCM_RIGHTS:
            fds = array.array('i')
            fds.frombytes(data[:4])
            return fds[0]
    raise RuntimeError('fusermount3 did not pass /dev/fuse fd via SCM_RIGHTS')


def is_mounted(mnt):
    real = os.path.realpath(mnt)
    for line in open('/proc/mounts', 'r', encoding='utf-8'):
        parts = line.split()
        if len(parts) >= 2 and parts[1] == real:
            return parts[2]
    return None


def test_f1_baseline():
    st = os.stat('/dev/fuse')
    mode = stat.S_IMODE(st.st_mode)
    dev_maj, dev_min = os.major(st.st_rdev), os.minor(st.st_rdev)
    assert (dev_maj, dev_min) == (10, 229), f'unexpected /dev/fuse rdev {(dev_maj, dev_min)}'
    assert mode == 0o666, f'expected /dev/fuse mode 0666, got {oct(mode)}'
    fd = os.open('/dev/fuse', os.O_RDWR)
    os.close(fd)
    fss = open('/proc/filesystems').read()
    for want in ('fuse', 'fuseblk', 'fusectl', 'overlay', 'squashfs'):
        assert want in fss, f'missing {want} in /proc/filesystems'
    fm_st = os.stat('/usr/bin/fusermount3')
    assert (fm_st.st_mode & stat.S_ISUID) != 0, 'fusermount3 missing setuid bit'
    lib = ctypes.CDLL('libfuse3.so.4')
    lib_ver = int(lib.fuse_version())
    u = subprocess.run(['unshare', '-Ur', '-m', 'sh', '-c', 'id -u'], capture_output=True, text=True, check=True)
    assert u.stdout.strip() == '0', f'unshare -Ur -m uid={u.stdout!r}'
    return {
        'uid': os.getuid(),
        'devFuse': f'{dev_maj}:{dev_min} mode={oct(mode)}',
        'libfuse3Version': lib_ver,
        'unprivilegedUsernsMount': True,
    }


def test_f2_rw_memfs():
    with tempfile.TemporaryDirectory(prefix='chrix-fuse-rw-') as td:
        mnt = os.path.join(td, 'mnt')
        os.mkdir(mnt)
        fs = MemFuseFS(readonly=False)
        fd = fusermount_open(mnt, 'fsname=chrixrw,subtype=memfs')
        stop = threading.Event()
        t = threading.Thread(target=fs.serve_loop, args=(fd, stop), daemon=True)
        t.start()
        try:
            assert is_mounted(mnt) == 'fuse.memfs', f'unexpected mount type: {is_mounted(mnt)}'
            os.mkdir(os.path.join(mnt, 'sub'))
            blob = bytes((i * 131 + 17) & 0xff for i in range(196608))  # 192 KiB multi-page payload
            want_sha = hashlib.sha256(blob).hexdigest()
            p1 = os.path.join(mnt, 'sub', 'data.bin')
            with open(p1, 'wb') as f:
                f.write(blob)
            got = open(p1, 'rb').read()
            assert len(got) == len(blob) and hashlib.sha256(got).hexdigest() == want_sha, '192 KiB FUSE RW SHA mismatch'

            # Truncate, rename, symlink, readlink, readdir, statvfs, unlink, rmdir
            os.truncate(p1, 4096)
            assert os.stat(p1).st_size == 4096
            p2 = os.path.join(mnt, 'sub', 'renamed.bin')
            os.rename(p1, p2)
            assert open(p2, 'rb').read() == blob[:4096]
            linkp = os.path.join(mnt, 'sub', 'link.bin')
            os.symlink('renamed.bin', linkp)
            assert os.readlink(linkp) == 'renamed.bin'
            assert open(linkp, 'rb').read() == blob[:4096]
            listing = sorted(os.listdir(os.path.join(mnt, 'sub')))
            assert listing == ['link.bin', 'renamed.bin'], f'unexpected readdir: {listing}'
            sv = os.statvfs(mnt)
            assert sv.f_bsize == 4096 and sv.f_blocks == 1024
            os.unlink(linkp)
            os.unlink(p2)
            os.rmdir(os.path.join(mnt, 'sub'))
            assert os.listdir(mnt) == []
        finally:
            subprocess.run(['fusermount3', '-u', mnt], check=True)
            stop.set()
            os.close(fd)
            t.join(timeout=5)
        assert is_mounted(mnt) is None, 'RW FUSE mount leaked in /proc/mounts'
        return {
            'initVersion': fs.init_version,
            'payloadBytes': 196608,
            'sha256Match': True,
            'opsCount': sum(fs.ops.values()),
            'cleanUnmount': True,
        }


def test_f3_appimage_squashfs_ro():
    """Build a real SquashFS image, embed it after a Type-2 AppImage stub header, mount RO over FUSE, execve AppRun."""
    with tempfile.TemporaryDirectory(prefix='chrix-appimage-') as td:
        src = os.path.join(td, 'appdir')
        os.makedirs(os.path.join(src, 'data'))
        payload = bytes((i * 73 + 5) & 0xff for i in range(65536))
        want_sha = hashlib.sha256(payload).hexdigest()
        open(os.path.join(src, 'data', 'payload.bin'), 'wb').write(payload)
        os.symlink('data/payload.bin', os.path.join(src, 'payload.link'))
        apprun = os.path.join(src, 'AppRun')
        open(apprun, 'w', encoding='utf-8').write(
            '#!/bin/sh\nset -eu\nDIR="$(dirname "$0")"\n'
            'SHA="$(sha256sum "$DIR/payload.link" | awk \'{print $1}\')"\n'
            'printf "APPRUN_OK:%s\\n" "$SHA"\n'
        )
        os.chmod(apprun, 0o755)

        sqfs = os.path.join(td, 'app.squashfs')
        subprocess.run(['mksquashfs', src, sqfs, '-noappend', '-no-progress', '-quiet'], check=True)
        sqfs_bytes = open(sqfs, 'rb').read()

        # Type-2 AppImage layout: fixed-offset stub header + SquashFS payload
        stub = b'#!/bin/sh\n# CHRIX-APPIMAGE-STUB\n'
        stub = stub.ljust(4096, b'\x00')
        appimage = os.path.join(td, 'demo.AppImage')
        open(appimage, 'wb').write(stub + sqfs_bytes)
        os.chmod(appimage, 0o755)

        # Extract embedded SquashFS payload from offset 4096 via unsquashfs and serve read-only over FUSE
        extracted_sqfs = os.path.join(td, 'embedded.sqfs')
        raw_img = open(appimage, 'rb').read()
        assert raw_img[4096:4100] == b'hsqs', 'missing SquashFS magic at AppImage offset 4096'
        open(extracted_sqfs, 'wb').write(raw_img[4096:])
        unpacked = os.path.join(td, 'unpacked')
        subprocess.run(['unsquashfs', '-q', '-d', unpacked, extracted_sqfs], check=True)

        mnt = os.path.join(td, 'mnt')
        os.mkdir(mnt)
        ready = os.path.join(td, 'f3.ready')
        # Serve the AppImage read-only FUSE filesystem from a dedicated daemon child process
        # (matching real AppImage/squashfuse architecture and avoiding Python GIL + vfork execve deadlock).
        daemon = subprocess.Popen([sys.executable, os.path.abspath(__file__), '--f3-daemon', unpacked, mnt, ready])
        try:
            for _ in range(150):
                if os.path.exists(ready) and open(ready).read().strip():
                    break
                if daemon.poll() is not None:
                    raise RuntimeError(f'F3 FUSE daemon exited early rc={daemon.returncode}')
                time.sleep(0.05)
            assert is_mounted(mnt) == 'fuse.appimage', f'unexpected mount type: {is_mounted(mnt)}'
            # Directly execve AppRun from inside the read-only FUSE mount!
            res = subprocess.run([os.path.join(mnt, 'AppRun')], capture_output=True, text=True, check=True)
            assert res.stdout.strip() == f'APPRUN_OK:{want_sha}', f'AppRun output mismatch: {res.stdout!r}'
            # Verify read-only enforcement (EROFS = 30)
            ro_err = None
            try:
                open(os.path.join(mnt, 'should_fail'), 'wb').write(b'x')
            except OSError as e:
                ro_err = e.errno
            assert ro_err == errno.EROFS, f'expected EROFS(30) on RO FUSE write, got {ro_err}'
        finally:
            subprocess.run(['fusermount3', '-u', mnt], check=False)
            try:
                daemon.wait(timeout=8)
            except subprocess.TimeoutExpired:
                daemon.kill()
                daemon.wait(timeout=5)
        assert is_mounted(mnt) is None, 'AppImage FUSE mount leaked in /proc/mounts'
        return {
            'squashfsBytes': len(sqfs_bytes),
            'execveFromFuse': True,
            'payloadSha256Match': True,
            'roWriteErrno': ro_err,
            'cleanUnmount': True,
        }


def test_f3_appimage_daemon_child(unpacked, mnt, ready_file):
    fs = MemFuseFS(readonly=True)
    fs.populate_from_dir(unpacked)
    fd = fusermount_open(mnt, 'ro,fsname=demo.AppImage,subtype=appimage')
    stop = threading.Event()
    t = threading.Thread(target=fs.serve_loop, args=(fd, stop), daemon=True)
    t.start()
    open(ready_file, 'w').write(str(os.getpid()))
    t.join()
    os.close(fd)


def test_f4_rootless_container_layer_child():
    """Runs inside `unshare -Ur -m`: mounts kernel FUSE RO layer directly (no setuid) + stacks writable overlayfs."""
    libc = ctypes.CDLL('libc.so.6', use_errno=True)
    libc.mount.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_ulong, ctypes.c_char_p]
    libc.mount.restype = ctypes.c_int
    libc.umount2.argtypes = [ctypes.c_char_p, ctypes.c_int]
    libc.umount2.restype = ctypes.c_int

    with tempfile.TemporaryDirectory(prefix='chrix-ctr-') as td:
        # Guest `/` is itself overlayfs; mount a private tmpfs in this userns/mntns
        # so overlayfs upperdir/workdir sit on a valid upper-capable backing fs.
        backing = os.path.join(td, 'backing')
        os.mkdir(backing)
        rc_tmp = libc.mount(b'tmpfs', backing.encode('utf-8'), b'tmpfs', 0, b'size=16m,mode=0755')
        if rc_tmp != 0:
            e = ctypes.get_errno()
            raise OSError(e, f'private tmpfs mount failed: {os.strerror(e)}')
        try:
            seed = os.path.join(backing, 'layer-seed')
            os.makedirs(os.path.join(seed, 'etc'))
            open(os.path.join(seed, 'etc', 'os-layer'), 'w').write('chrix-ro-layer-v1\n')
            open(os.path.join(seed, 'etc', 'to-delete'), 'w').write('ephemeral\n')

            lower = os.path.join(backing, 'lower')
            upper = os.path.join(backing, 'upper')
            work = os.path.join(backing, 'work')
            merged = os.path.join(backing, 'merged')
            for d in (lower, upper, work, merged):
                os.mkdir(d)

            fs = MemFuseFS(readonly=True, uid=0, gid=0)
            fs.populate_from_dir(seed)
            fd = os.open('/dev/fuse', os.O_RDWR | os.O_CLOEXEC)
            opts = f'fd={fd},rootmode=40000,user_id=0,group_id=0'.encode('ascii')
            rc = libc.mount(b'chrixlayer', lower.encode('utf-8'), b'fuse', MS_RDONLY | MS_NOSUID | MS_NODEV, opts)
            if rc != 0:
                e = ctypes.get_errno()
                os.close(fd)
                raise OSError(e, f'direct userns FUSE mount failed: {os.strerror(e)}')

            stop = threading.Event()
            t = threading.Thread(target=fs.serve_loop, args=(fd, stop), daemon=True)
            t.start()
            ovl_mounted = False
            try:
                assert open(os.path.join(lower, 'etc', 'os-layer')).read() == 'chrix-ro-layer-v1\n'
                # Stack writable overlayfs over the read-only FUSE container layer!
                ovl_opts = f'lowerdir={lower},upperdir={upper},workdir={work},userxattr'.encode('utf-8')
                rc2 = libc.mount(b'overlay', merged.encode('utf-8'), b'overlay', 0, ovl_opts)
                if rc2 != 0:
                    e = ctypes.get_errno()
                    raise OSError(e, f'overlayfs over FUSE lower failed: {os.strerror(e)}')
                ovl_mounted = True

                # Verify lower read, copy-up write preserving lower, new upper file, and whiteout deletion
                assert open(os.path.join(merged, 'etc', 'os-layer')).read() == 'chrix-ro-layer-v1\n'
                open(os.path.join(merged, 'etc', 'os-layer'), 'w').write('copied-up-v2\n')
                assert open(os.path.join(merged, 'etc', 'os-layer')).read() == 'copied-up-v2\n'
                assert open(os.path.join(lower, 'etc', 'os-layer')).read() == 'chrix-ro-layer-v1\n'
                open(os.path.join(merged, 'etc', 'added'), 'w').write('upper-only\n')
                os.unlink(os.path.join(merged, 'etc', 'to-delete'))
                assert not os.path.exists(os.path.join(merged, 'etc', 'to-delete'))
                assert os.path.exists(os.path.join(lower, 'etc', 'to-delete'))
            finally:
                if ovl_mounted:
                    assert libc.umount2(merged.encode('utf-8'), 0) == 0, 'overlay umount2 failed'
                assert libc.umount2(lower.encode('utf-8'), 0) == 0, 'lower FUSE umount2 failed'
                stop.set()
                os.close(fd)
                t.join(timeout=5)
            assert is_mounted(merged) is None and is_mounted(lower) is None
        finally:
            libc.umount2(backing.encode('utf-8'), 0)
        print(json.dumps({
            'directUsernsFuseMount': True,
            'overlayOverFuseLower': True,
            'copyUpPreservedLower': True,
            'whiteoutDelete': True,
            'cleanUnmount': True,
        }))


def test_f4_rootless_container_layer():
    r = subprocess.run(
        ['unshare', '-Ur', '-m', sys.executable, os.path.abspath(__file__), '--f4-child'],
        capture_output=True, text=True,
    )
    if r.returncode != 0:
        raise RuntimeError(f'F4 child failed rc={r.returncode}\nstdout={r.stdout}\nstderr={r.stderr}')
    return json.loads(r.stdout.strip().splitlines()[-1])


def test_f5_sigkill_daemon_child(mnt, ready_file):
    fs = MemFuseFS(readonly=False)
    fs.nodes[2] = {'ino': 2, 'mode': stat.S_IFREG | 0o644, 'children': {}, 'data': b'BEFORE-KILL\n', 'target': b'', 'nlink': 1}
    fs.nodes[1]['children'][b'alive.txt'] = 2
    fd = fusermount_open(mnt, 'fsname=chrixkill,subtype=killtest')
    stop = threading.Event()
    t = threading.Thread(target=fs.serve_loop, args=(fd, stop), daemon=True)
    t.start()
    open(ready_file, 'w').write(str(os.getpid()))
    while True:
        time.sleep(1.0)


def test_f5_abnormal_exit_cleanup():
    with tempfile.TemporaryDirectory(prefix='chrix-fuse-kill-') as td:
        mnt = os.path.join(td, 'mnt')
        os.mkdir(mnt)
        ready = os.path.join(td, 'ready.pid')
        proc = subprocess.Popen([sys.executable, os.path.abspath(__file__), '--f5-daemon', mnt, ready])
        try:
            for _ in range(100):
                if os.path.exists(ready) and open(ready).read().strip():
                    break
                time.sleep(0.05)
            assert open(os.path.join(mnt, 'alive.txt'), 'rb').read() == b'BEFORE-KILL\n'
            assert is_mounted(mnt) == 'fuse.killtest'

            # Abruptly SIGKILL the FUSE daemon while mounted!
            os.kill(proc.pid, signal.SIGKILL)
            proc.wait(timeout=10)

            # Accessing the orphaned FUSE mount must fail promptly with ENOTCONN (107), never hang
            t0 = time.monotonic()
            got_err = None
            try:
                os.stat(os.path.join(mnt, 'alive.txt'))
            except OSError as e:
                got_err = e.errno
            dt_ms = (time.monotonic() - t0) * 1000.0
            assert got_err == errno.ENOTCONN, f'expected ENOTCONN(107) after SIGKILL, got {got_err}'
            assert dt_ms < 2000.0, f'orphaned FUSE stat took too long: {dt_ms:.1f} ms'

            # Clean lazy detach via fusermount3 -u -z removes stale mountpoint
            subprocess.run(['fusermount3', '-u', '-z', mnt], check=True)
            assert is_mounted(mnt) is None, 'stale FUSE mount remained in /proc/mounts after fusermount3 -u -z'

            # Verify immediate clean remount at the exact same path!
            fs2 = MemFuseFS(readonly=False)
            fs2.nodes[2] = {'ino': 2, 'mode': stat.S_IFREG | 0o644, 'children': {}, 'data': b'REMOUNTED-OK\n', 'target': b'', 'nlink': 1}
            fs2.nodes[1]['children'][b'after.txt'] = 2
            fd2 = fusermount_open(mnt, 'fsname=chrixremount,subtype=remount')
            stop2 = threading.Event()
            t2 = threading.Thread(target=fs2.serve_loop, args=(fd2, stop2), daemon=True)
            t2.start()
            try:
                assert open(os.path.join(mnt, 'after.txt'), 'rb').read() == b'REMOUNTED-OK\n'
            finally:
                subprocess.run(['fusermount3', '-u', mnt], check=True)
                stop2.set()
                os.close(fd2)
                t2.join(timeout=5)
            assert is_mounted(mnt) is None, 'remounted FUSE leaked in /proc/mounts'
            return {
                'enotconnErrno': got_err,
                'enotconnDetectMs': round(dt_ms, 2),
                'lazyDetachClearedMounts': True,
                'remountSamePathOk': True,
            }
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)


if __name__ == '__main__':
    if len(sys.argv) >= 5 and sys.argv[1] == '--f3-daemon':
        test_f3_appimage_daemon_child(sys.argv[2], sys.argv[3], sys.argv[4])
        sys.exit(0)
    if len(sys.argv) >= 2 and sys.argv[1] == '--f4-child':
        test_f4_rootless_container_layer_child()
        sys.exit(0)
    if len(sys.argv) >= 4 and sys.argv[1] == '--f5-daemon':
        test_f5_sigkill_daemon_child(sys.argv[2], sys.argv[3])
        sys.exit(0)
    out = {}
    for key, fn in (
        ('f1_baseline', test_f1_baseline),
        ('f2_rw_memfs', test_f2_rw_memfs),
        ('f3_appimage_ro', test_f3_appimage_squashfs_ro),
        ('f4_rootless_container_layer', test_f4_rootless_container_layer),
        ('f5_sigkill_cleanup', test_f5_abnormal_exit_cleanup),
    ):
        print(f'[FUSE-START] {key}', file=sys.stderr, flush=True)
        out[key] = fn()
        print(f'[FUSE-DONE] {key}', file=sys.stderr, flush=True)
    print('FUSE_MATRIX_JSON:' + json.dumps(out))
'''


NODE_SDK_CHECK_MJS = r'''
import assert from 'node:assert/strict';

const [sdkUrl, bundle, home, envName] = process.argv.slice(2);
const { Runtime } = await import(sdkUrl);
const rt = await Runtime.discover({ bundle, home, verifyBundle: false, arch: 'amd64' });

const info = await rt.hostInfo();
assert.ok(info.MulticoreGuidance, 'hostInfo missing MulticoreGuidance');
assert.ok(info.MulticoreGuidance.FlowControl, 'hostInfo missing FlowControl');

const recDefault = await rt.recommendResources({ workload: 'default' });
const recBuild = await rt.recommendResources({ workload: 'build' });
const recLight = await rt.recommendResources({ workload: 'lightweight' });
assert.equal(recLight.recommendedCpus, 1);
assert.ok(recDefault.recommendedCpus >= 1 && recDefault.recommendedCpus <= recDefault.safeMaxCpus);
assert.ok(recBuild.recommendedCpus >= recDefault.recommendedCpus && recBuild.recommendedCpus <= recBuild.maxCpus);
const fc = await rt.flowControl();
assert.ok(fc.MaxConcurrentControlOps >= 1 && fc.MaxPtySlotsPerGuest >= 1);

const listed = await rt.list();
const mine = listed.find(e => e.Name === envName);
assert.ok(mine, `env ${envName} not in rt.list()`);
assert.equal(mine.defaultCpus, recDefault.recommendedCpus);
assert.equal(mine.recommendedCpus, recDefault.recommendedCpus);
assert.equal(mine.safeMaxCpus, recDefault.safeMaxCpus);

const sess = await rt.connect(envName);
try {
  assert.equal(sess.maxInFlight, fc.MaxConcurrentControlOps);
  const caps = await sess.hostCapabilities();
  assert.equal(caps.MulticoreGuidance.RecommendedDefaultCpus, recDefault.recommendedCpus);
  assert.equal(caps.MulticoreGuidance.FlowControl.MaxConcurrentControlOps, fc.MaxConcurrentControlOps);

  const es = await sess.openExecSession({ persistentShell: true });
  try {
    const st = await es.status();
    assert.equal(st.persistentShell, true);
    assert.equal(st.defaultCpus, recDefault.recommendedCpus);
    assert.equal(st.recommendedCpus, recDefault.recommendedCpus);
    assert.equal(st.flowControl.maxConcurrentCalls, fc.MaxConcurrentControlOps);
  } finally {
    await es.close();
  }

  // Test JS client-side flow-control cap (fire maxInFlight slow calls + 1 extra)
  const slow = [];
  for (let i = 0; i < sess.maxInFlight; i++) {
    slow.push(sess.exec('sleep 1; printf OK'));
  }
  let gotFlowErr = null;
  try {
    await sess.exec('printf OVER');
  } catch (e) {
    gotFlowErr = e;
  }
  assert.ok(gotFlowErr && gotFlowErr.code === 'CHRIX_FLOW_CONTROL', `expected CHRIX_FLOW_CONTROL, got ${gotFlowErr}`);
  const results = await Promise.all(slow);
  assert.ok(results.every(r => r.code === 0 && r.output === 'OK'), 'in-flight calls failed');
} finally {
  await sess.close();
}

console.log(JSON.stringify({
  nodeSdkParityOk: true,
  recommendedDefaultCpus: recDefault.recommendedCpus,
  recommendedBuildCpus: recBuild.recommendedCpus,
  recommendedLightweightCpus: recLight.recommendedCpus,
  flowControlMaxInFlight: fc.MaxConcurrentControlOps,
  jsClientBackpressureOk: true,
}));
'''


def test_raw_mcp_backpressure(rt: Runtime, env_name: str, expected_max: int):
    """Fire expected_max concurrent slow tools/call on raw MCP stdio, verify (expected_max+1)th returns -32029 and dup id returns -32602."""
    proc = rt.popen(['mcp', env_name], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    q = queue.Queue()

    def reader():
        for line in proc.stdout:
            q.put(json.loads(line))
        q.put(None)

    t = threading.Thread(target=reader, daemon=True)
    t.start()

    def send(obj):
        proc.stdin.write((json.dumps({'jsonrpc': '2.0', **obj}) + '\n').encode('utf-8'))
        proc.stdin.flush()

    def recv_id(want_id, stash, timeout=20.0):
        if want_id in stash:
            return stash.pop(want_id)
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            item = q.get(timeout=max(0.1, end - time.monotonic()))
            if item is None:
                raise RuntimeError('MCP closed prematurely')
            if item.get('id') == want_id:
                return item
            stash[item.get('id')] = item
        raise TimeoutError(f'timeout waiting for MCP id={want_id}')

    stash = {}
    try:
        send({'id': 1, 'method': 'initialize', 'params': {'protocolVersion': '2025-06-18', 'capabilities': {}, 'clientInfo': {'name': 'f12-test', 'version': '1'}}})
        r_init = recv_id(1, stash)
        need('result' in r_init, f'MCP init failed: {r_init}')

        # Verify scoped environments_list backward-compatible shape (array of 1 string)
        send({'id': 2, 'method': 'tools/call', 'params': {'name': 'environments_list', 'arguments': {}}})
        r_el = recv_id(2, stash)
        el_val = json.loads(r_el['result']['content'][0]['text'])
        need(el_val == [env_name], f'scoped environments_list broke backward compat: {el_val!r}')

        # Fire expected_max concurrent blocking guest_exec calls (ids 100..100+expected_max-1)
        for i in range(expected_max):
            send({'id': 100 + i, 'method': 'tools/call', 'params': {'name': 'guest_exec', 'arguments': {'environment': env_name, 'command': 'sleep 1.2; printf OK'}}})
        # Immediately fire a duplicate id (100) and an over-limit call (id 999)
        send({'id': 100, 'method': 'tools/call', 'params': {'name': 'guest_exec', 'arguments': {'environment': env_name, 'command': 'printf DUP'}}})
        send({'id': 999, 'method': 'tools/call', 'params': {'name': 'guest_exec', 'arguments': {'environment': env_name, 'command': 'printf OVER'}}})

        # Collect the over-limit -32029 error immediately
        r_over = recv_id(999, stash, timeout=10.0)
        need(r_over.get('error', {}).get('code') == -32029, f'expected -32029 flow-control error, got {r_over}')

        # Collect all remaining responses (1 duplicate -32602 for id 100 + expected_max successes for 100..100+expected_max-1)
        seen_dup_err = False
        ok_ids = set()
        deadline = time.monotonic() + 25.0
        # Check stashed items first
        pending_items = list(stash.values())
        stash.clear()
        while (len(ok_ids) < expected_max or not seen_dup_err) and time.monotonic() < deadline:
            item = pending_items.pop(0) if pending_items else q.get(timeout=max(0.1, deadline - time.monotonic()))
            if item is None:
                break
            rid = item.get('id')
            if rid == 100 and 'error' in item:
                need(item['error'].get('code') == -32602 and 'duplicate' in item['error'].get('message', '').lower(), f'unexpected dup error: {item}')
                seen_dup_err = True
            elif rid is not None and 100 <= rid < 100 + expected_max and 'result' in item:
                val = json.loads(item['result']['content'][0]['text'])
                need(val['exit'] == 0 and val['output'] == 'OK', f'concurrent exec {rid} failed: {val}')
                ok_ids.add(rid)
        need(seen_dup_err, 'duplicate request id did not return -32602')
        need(len(ok_ids) == expected_max, f'expected {expected_max} concurrent successes, got {len(ok_ids)}')
        return {
            'scopedEnvironmentsListCompat': True,
            'concurrentInFlight': expected_max,
            'overLimitCode': -32029,
            'duplicateIdCode': -32602,
        }
    finally:
        try:
            proc.stdin.close()
        except Exception:
            pass
        try:
            proc.wait(timeout=8)
        except subprocess.TimeoutExpired:
            proc.terminate()
            proc.wait(timeout=5)


def run_suite(rt_dir: Path, assets_manifest: Path, home_dir: Path):
    if home_dir.exists():
        shutil.rmtree(home_dir)
    home_dir.mkdir(parents=True, exist_ok=True)
    rt = Runtime(rt_dir, home_dir, verify=False, arch='amd64')
    rt.env['CHRIX_ASSETS'] = str(assets_manifest.resolve())
    rt.env['CHRIX_NO_WARM_POOL'] = '1'
    report = {}

    # ---- Part B1: CLI host-info & Python SDK recommend_resources ----
    hinfo = rt.host_info()
    topo = hinfo['CpuTopology']
    mc = hinfo['MulticoreGuidance']
    fc = mc['FlowControl']
    need(mc['RecommendedLightweightCpus'] == 1, f'bad lightweight cpus: {mc}')
    need(1 <= mc['RecommendedDefaultCpus'] <= mc['SafeMaxGuestCpus'] <= mc['MaxGuestCpus'], f'bad cpu hierarchy: {mc}')
    need(mc['RecommendedDefaultCpus'] <= mc['RecommendedBuildCpus'] <= mc['SafeMaxGuestCpus'], f'bad build cpus: {mc}')
    need(fc['MaxConcurrentControlOps'] == 8 and fc['MaxQueuedControlOps'] == 16 and fc['MaxPtySlotsPerGuest'] == 8, f'bad flowControl: {fc}')
    need(fc['HostTotalRamMiB'] > 0 and fc['AdmissionTotalSlots'] > 0, f'bad admission snapshot: {fc}')

    py_rec_def = rt.recommend_resources(workload='default')
    py_rec_bld = rt.recommend_resources(workload='build')
    py_rec_lgt = rt.recommend_resources(workload='lightweight')
    need(py_rec_def['recommended_cpus'] == mc['RecommendedDefaultCpus'], 'py sdk default cpus mismatch')
    need(py_rec_bld['recommended_cpus'] == mc['RecommendedBuildCpus'], 'py sdk build cpus mismatch')
    need(py_rec_lgt['recommended_cpus'] == 1, 'py sdk lightweight cpus mismatch')
    need(rt.flow_control()['MaxConcurrentControlOps'] == 8, 'py sdk flow_control mismatch')
    need(issubclass(RateLimited, ChrixError), 'RateLimited must inherit ChrixError')

    # ---- Part B2: CLI create / configure / list backward compatibility & --cpus auto / --ram auto ----
    # 1) Legacy create without --cpus MUST stay 1c / 512 MiB!
    c_legacy = json.loads(rt.cli('create', 'f12legacy', 'restricted', '--arch', 'amd64', '--offline').stdout)
    need(c_legacy['defaultCpus'] == 1 and c_legacy['defaultRam'] == 512, f'backward compat broken: {c_legacy}')
    need(c_legacy['cpusSource'] == 'default' and c_legacy['ramSource'] == 'default', f'bad source tags: {c_legacy}')
    need(c_legacy['recommendedCpus'] == mc['RecommendedDefaultCpus'] and c_legacy['safeMaxCpus'] == mc['SafeMaxGuestCpus'], f'missing hints: {c_legacy}')

    # 2) Lightweight create with --cpus auto --ram auto -> 1c / 64 MiB
    c_light = json.loads(rt.cli('create', 'f12light', 'lightweight', '--arch', 'amd64', '--cpus', 'auto', '--ram', 'auto').stdout)
    need(c_light['defaultCpus'] == 1 and c_light['defaultRam'] == 64 and c_light['cpusSource'] == 'auto', f'bad light auto: {c_light}')

    # 3) Standard create with --cpus auto --ram auto -> resolves dynamically from HostCapabilities!
    c_auto = json.loads(rt.cli('create', 'f12auto', 'restricted', '--arch', 'amd64', '--offline', '--cpus', 'auto', '--ram', 'auto').stdout)
    need(c_auto['defaultCpus'] == mc['RecommendedDefaultCpus'], f'auto cpus mismatch: {c_auto}')
    need(c_auto['defaultRam'] == mc['RecommendedDefaultRamMiB'], f'auto ram mismatch: {c_auto}')
    need(c_auto['cpusSource'] == 'auto' and c_auto['ramSource'] == 'auto', f'bad auto source tags: {c_auto}')

    # 4) Verify `chrix list` exposes defaultCpus + recommendedCpus + recommendedRamMiB + safeMaxCpus
    listed = rt.list_environments()
    by_name = {x['Name']: x for x in listed}
    need(by_name['f12legacy']['defaultCpus'] == 1 and by_name['f12legacy']['recommendedCpus'] == mc['RecommendedDefaultCpus'], f'list legacy bad: {by_name["f12legacy"]}')
    need(by_name['f12auto']['defaultCpus'] == mc['RecommendedDefaultCpus'] and by_name['f12auto']['safeMaxCpus'] == mc['SafeMaxGuestCpus'], f'list auto bad: {by_name["f12auto"]}')
    print(f"[PASS] CLI/Python SDK multicore guidance: hybrid={topo['IsHybrid']} ({topo['PerformanceCores']}P+{topo['EfficiencyCores']}E), defaultRec={mc['RecommendedDefaultCpus']}c/{mc['RecommendedDefaultRamMiB']}MiB, buildRec={mc['RecommendedBuildCpus']}c/{mc['RecommendedBuildRamMiB']}MiB, legacyCreate=1c, autoCreate={c_auto['defaultCpus']}c", flush=True)

    # ---- Boot `f12auto` (using its auto-configured recommended CPUs & RAM!) for live FUSE + MCP + Node SDK matrix ----
    env = rt.create('f12run', profile='restricted', arch='amd64', cpus='auto', ram='auto', offline=True)
    try:
        env.start(mode='jit', timeout=90)
        rc_nproc, out_nproc = env.execute('nproc')
        need(rc_nproc == 0 and int(out_nproc.strip()) == mc['RecommendedDefaultCpus'], f'guest nproc={out_nproc!r} != auto {mc["RecommendedDefaultCpus"]}')

        # Verify Python SDK MCP host_capabilities & ExecSession.status()
        mcp_caps = env.host_capabilities()
        need(mcp_caps['MulticoreGuidance']['RecommendedDefaultCpus'] == mc['RecommendedDefaultCpus'], 'MCP host_capabilities mismatch')
        with env.open_session(persistent_shell=True) as sess:
            st = sess.status()
            need(st['persistentShell'] is True and st['defaultCpus'] == mc['RecommendedDefaultCpus'], f'bad session status: {st}')
            need(st['flowControl']['maxConcurrentCalls'] == 8 and st['flowControl']['maxPtySlotsPerGuest'] == 8, f'bad session flowControl: {st}')

        # ---- Part B3: Live MCP concurrency backpressure (-32029) & duplicate id (-32602) ----
        mcp_fc = test_raw_mcp_backpressure(rt, 'f12run', fc['MaxConcurrentControlOps'])
        print(f"[PASS] MCP flow control: {mcp_fc['concurrentInFlight']} concurrent OK, 9th rejected with {mcp_fc['overLimitCode']}, dup id rejected with {mcp_fc['duplicateIdCode']}", flush=True)

        # ---- Part B4: Live Node/JS SDK parity + client-side flow control ----
        js_script = home_dir / 'node_sdk_check.mjs'
        js_script.write_text(NODE_SDK_CHECK_MJS, encoding='utf-8')
        node_run = subprocess.run(
            ['node', str(js_script), (ROOT / 'sdk' / 'js' / 'chrix.mjs').as_uri(), str(rt_dir), str(home_dir), 'f12run'],
            cwd=str(ROOT), env=rt.env, capture_output=True, text=True, timeout=60,
        )
        need(node_run.returncode == 0, f'Node SDK check failed rc={node_run.returncode}\nout={node_run.stdout}\nerr={node_run.stderr}')
        node_report = json.loads(node_run.stdout.strip().splitlines()[-1])
        print(f"[PASS] Node/JS SDK parity: recDefault={node_report['recommendedDefaultCpus']}c, recBuild={node_report['recommendedBuildCpus']}c, maxInFlight={node_report['flowControlMaxInFlight']}, clientBackpressure=OK", flush=True)

        # ---- Part A: Live Guest FUSE Compatibility Matrix (F1..F5) as unprivileged `mio` ----
        guest_script = home_dir / 'guest_fuse_matrix.py'
        guest_script.write_text(GUEST_FUSE_MATRIX_SCRIPT, encoding='utf-8')
        rt.cli('put', 'f12run', str(guest_script), '/tmp/guest_fuse_matrix.py')
        r_fuse = rt.cli(
            'exec', 'f12run',
            'chmod 0755 /tmp/guest_fuse_matrix.py && su -s /bin/sh mio -c "python3 /tmp/guest_fuse_matrix.py"',
            '--timeout', '60', timeout=90, check=False,
        )
        fuse_out = r_fuse.stdout.decode('utf-8', errors='replace')
        fuse_err = r_fuse.stderr.decode('utf-8', errors='replace')
        need(r_fuse.returncode == 0, f'FUSE matrix failed rc={r_fuse.returncode}\nstdout:\n{fuse_out}\nstderr:\n{fuse_err}')
        marker = 'FUSE_MATRIX_JSON:'
        need(marker in fuse_out, f'FUSE matrix did not emit JSON:\n{fuse_out}\nstderr:\n{fuse_err}')
        fuse_report = json.loads(fuse_out.split(marker, 1)[1].strip().splitlines()[0])
        print(f"[PASS] Guest FUSE matrix (mio uid={fuse_report['f1_baseline']['uid']}): F1 /dev/fuse 0666 + userns, F2 192KiB RW memfs (ABI {fuse_report['f2_rw_memfs']['initVersion']}), F3 AppImage RO SquashFS execve + EROFS, F4 rootless container FUSE+overlayfs copy-up/whiteout, F5 SIGKILL ENOTCONN ({fuse_report['f5_sigkill_cleanup']['enotconnDetectMs']} ms) + lazy detach + remount", flush=True)

        report = {
            'hostTopology': topo,
            'multicoreGuidance': mc,
            'cliCreateCompat': {
                'legacyDefaultCpus': c_legacy['defaultCpus'],
                'legacyDefaultRam': c_legacy['defaultRam'],
                'lightweightAutoCpus': c_light['defaultCpus'],
                'lightweightAutoRam': c_light['defaultRam'],
                'standardAutoCpus': c_auto['defaultCpus'],
                'standardAutoRam': c_auto['defaultRam'],
                'guestObservedNproc': int(out_nproc.strip()),
            },
            'mcpFlowControl': mcp_fc,
            'nodeSdk': node_report,
            'fuseMatrix': fuse_report,
        }
    finally:
        env.close()

    # Verify clean stopped state
    final_list = {x['Name']: x for x in rt.list_environments()}
    need(final_list['f12run']['state'] == 'stopped', f'f12run not stopped: {final_list["f12run"]}')
    report['finalState'] = final_list['f12run']['state']
    print(json.dumps(report, indent=2), flush=True)
    return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--runtime', type=Path, default=ROOT / '.work/f12-rt')
    ap.add_argument('--assets', type=Path, default=ROOT / '.work/f12-assets/manifest.json')
    ap.add_argument('--home', type=Path, default=ROOT / '.work/f12-home')
    a = ap.parse_args()
    return run_suite(a.runtime.resolve(), a.assets.resolve(), a.home.resolve())


if __name__ == '__main__':
    sys.exit(main())
