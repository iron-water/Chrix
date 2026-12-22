# SPDX-License-Identifier: GPL-2.0-or-later
"""Preserve case-sensitive ARM64 xtables paths on case-insensitive staging volumes."""
import stat
import subprocess
import tarfile
import tempfile
from pathlib import Path

MARK_TARGET = 'usr/lib/aarch64-linux-gnu/xtables/libxt_MARK.so'
MARK_STAGED = MARK_TARGET + '.staging'


def staging_name(path):
    if path.casefold() == MARK_STAGED.casefold():
        raise ValueError('reserved xtables staging name in guest payload')
    return MARK_STAGED if path == MARK_TARGET else path


def archive_tree(tree, archive, executables, private_dirs):
    seen, regular, directories = set(), set(), set()
    with tarfile.open(archive, 'x:', format=tarfile.USTAR_FORMAT) as output:
        def visit(directory):
            for path in sorted(directory.iterdir()):
                name = path.relative_to(tree).as_posix()
                if name == 'upper/' + MARK_STAGED:
                    name = 'upper/' + MARK_TARGET
                if name in seen:
                    raise ValueError(f'duplicate ext4 member: {name}')
                seen.add(name)
                st = path.lstat()
                item = tarfile.TarInfo(name)
                item.uid = item.gid = 0
                item.uname = item.gname = 'root'
                if stat.S_ISDIR(st.st_mode):
                    directories.add(name)
                    item.type = tarfile.DIRTYPE
                    item.mode = 0o700 if name in private_dirs else 0o755
                    output.addfile(item)
                    visit(path)
                elif stat.S_ISLNK(st.st_mode):
                    item.type = tarfile.SYMTYPE
                    item.linkname = path.readlink().as_posix()
                    item.mode = 0o777
                    output.addfile(item)
                elif stat.S_ISREG(st.st_mode) and st.st_nlink == 1:
                    regular.add(name)
                    item.mode = 0o755 if name in executables else 0o644
                    item.size = st.st_size
                    with path.open('rb') as source:
                        output.addfile(item, source)
                else:
                    raise ValueError(f'unsupported ext4 staging entry: {name}')

        visit(tree)
        missing = (set(executables) - regular) | (set(private_dirs) - directories)
        if missing:
            raise ValueError(f'missing ext4 staging entries: {sorted(missing)}')


def populate_ext4(tree, disk, executables, *, private_dirs):
    # mke2fs reads names and ownership from the archive without resolving those
    # names on the host filesystem or needing a privileged mount.
    with tempfile.TemporaryDirectory(prefix='.ext4-', dir=tree.parent) as work:
        archive = Path(work) / 'root.tar'
        archive_tree(tree, archive, executables, private_dirs)
        subprocess.run(['mke2fs', '-q', '-F', '-t', 'ext4', '-m', '0', '-L', 'chrix-g1-rw',
                        '-E', 'lazy_itable_init=0,nodiscard', '-d', str(archive), str(disk)], check=True)
