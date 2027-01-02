#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Stream a RTP1 payload archive into the guest rootfs (and free it afterwards).

The initramfs keeps the two large runtimes (dotnet, node) as gzip-compressed
RTP1 archives instead of raw files so unpacking the cpio at boot does not need
their full uncompressed size in RAM at once.  Each archive is streamed to its
final paths and then unlinked; the orchestrator drops the extracted tree after
the matching probe so the 384 MiB guest never holds more than one runtime.

usage: unpack.py <archive.rtp.gz> [--root /]
       unpack.py --drop <dir>
"""
import gzip
import os
import sys

MAGIC = b"RTP1\n"
CHUNK = 1 << 18


class UnpackError(RuntimeError):
    pass


def read_exact(stream, size):
    data = stream.read(size)
    if len(data) != size:
        raise UnpackError("unexpected end of archive")
    return data


def unpack(archive, root):
    count = 0
    total = 0
    with open(archive, "rb") as raw:
        with gzip.GzipFile(fileobj=raw, mode="rb") as gz:
            if read_exact(gz, len(MAGIC)) != MAGIC:
                raise UnpackError("bad archive magic")
            while True:
                kind = read_exact(gz, 1)
                if kind == b"Z":
                    break
                name_len = int.from_bytes(read_exact(gz, 4), "little")
                mode = int.from_bytes(read_exact(gz, 4), "little")
                size = int.from_bytes(read_exact(gz, 8), "little")
                if name_len == 0 or name_len > 400:
                    raise UnpackError("bad entry header")
                name = read_exact(gz, name_len).decode("ascii")
                parts = name.split("/")
                if name.startswith("/") or ".." in parts or "" in parts:
                    raise UnpackError("bad entry path: %r" % name)
                target = os.path.join(root, name)
                if kind == b"D":
                    if size != 0:
                        raise UnpackError("directory entry with data")
                    os.makedirs(target, exist_ok=True)
                    continue
                if kind != b"F":
                    raise UnpackError("bad entry kind: %r" % kind)
                parent = os.path.dirname(target)
                if parent:
                    os.makedirs(parent, exist_ok=True)
                remaining = size
                with open(target, "wb") as out:
                    while remaining:
                        block = gz.read(min(CHUNK, remaining))
                        if not block:
                            raise UnpackError("short file data: %s" % name)
                        out.write(block)
                        remaining -= len(block)
                os.chmod(target, mode & 0o777)
                count += 1
                total += size
    os.unlink(archive)
    return count, total


def drop(path):
    removed = 0
    freed = 0
    if os.path.isfile(path):
        freed = os.path.getsize(path)
        os.unlink(path)
        return 1, freed
    for root, dirs, files in os.walk(path, topdown=False):
        for name in files:
            full = os.path.join(root, name)
            freed += os.path.getsize(full)
            os.unlink(full)
            removed += 1
        for name in dirs:
            os.rmdir(os.path.join(root, name))
    if os.path.isdir(path):
        os.rmdir(path)
    return removed, freed


def main(argv):
    if argv and argv[0] == "--drop":
        if len(argv) != 2:
            print("unpack.py: --drop needs exactly one path", file=sys.stderr)
            return 2
        removed, freed = drop(argv[1])
        print("RT_UNPACK=drop path=%s files=%d freed_bytes=%d" % (argv[1], removed, freed), flush=True)
        return 0
    if not argv or argv[0] in ("-h", "--help"):
        print(__doc__.strip())
        return 0
    archive = argv[0]
    root = "/"
    rest = argv[1:]
    while rest:
        if rest[0] == "--root" and len(rest) >= 2:
            root = rest[1]
            rest = rest[2:]
        else:
            print("unpack.py: unknown option %r" % rest[0], file=sys.stderr)
            return 2
    count, total = unpack(archive, root)
    print("RT_UNPACK=archive=%s files=%d bytes=%d removed_archive=1" % (archive, count, total), flush=True)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except (UnpackError, OSError) as exc:
        print("RT_ERROR=unpack:%s" % exc, flush=True)
        sys.exit(1)
