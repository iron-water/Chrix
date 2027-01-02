#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Append the preselected VM generation counter driver to a freshly staged guest image."""
from pathlib import Path
import sys
import pack


def load(driver: Path, name: str):
    data = driver.read_bytes()
    if driver.suffix == '.zst':
        from compression.zstd import decompress
        data = decompress(data)
    if not data.startswith(b'\x7fELF') or b'name=' + name.encode('ascii') + b'\0' not in data:
        raise ValueError('expected the matching Linux module ' + name)
    return ('task/' + name + '.ko', 0o100400, data, (0, 0))


def append(driver: Path, archives: list[Path]):
    entries = [load(driver, 'vmgenid')]
    vsock = driver.parents[2] / 'net/vmw_vsock'
    for name in ('vsock', 'vmw_vsock_virtio_transport_common', 'vmw_vsock_virtio_transport'):
        filename = vsock / (name + '.ko' + ('.zst' if driver.suffix == '.zst' else ''))
        if filename.is_file():
            entries.append(load(filename, name))
    archive = pack.newc_image(entries)
    for path in archives:
        with path.open('ab') as stream:
            stream.write(b'\0' * (-stream.tell() % 4))
            stream.write(archive)


if __name__ == '__main__':
    append(Path(sys.argv[1]), [Path(p) for p in sys.argv[2:]])
