#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Rebuild a disposable task.exec image from the selected Linux runtime files."""
import argparse
import gzip
import hashlib
import os
from pathlib import Path
import re
import subprocess
import sysconfig

import pack


def build(agent, runner, dotnet, srbk=None):
    files = {}
    dependencies = set()
    links = {'bin': 'usr/bin', 'lib': 'usr/lib', 'lib64': 'usr/lib64', 'usr/bin/sh': 'dash',
             'usr/bin/dotnet': '../share/dotnet/dotnet', 'usr/bin/python3': Path('/usr/bin/python3').resolve().name}
    lib = Path('/usr/lib/x86_64-linux-gnu')
    std = Path(sysconfig.get_path('stdlib')).resolve()
    dotnet = dotnet.resolve(strict=True)
    versions = [p for p in (dotnet/'shared/Microsoft.NETCore.App').iterdir() if re.fullmatch(r'11\.0\.\d+', p.name)]
    runtime = max(versions, key=lambda p: int(p.name.rsplit('.', 1)[1]))
    hostfxr = dotnet/'host/fxr'/runtime.name/'libhostfxr.so'

    def copy(path, dest=None, *, elf=False):
        real = path.resolve(strict=True)
        if not (real.is_relative_to('/usr') or real.is_relative_to(dotnet)):
            raise ValueError(f'not a runtime file: {path.name}')
        name = (dest or path.as_posix()).lstrip('/')
        if name in files:
            return
        files[name] = (real.read_bytes(), 0o755 if elf else 0o644)
        if elf:
            dependencies.add(real)

    for name in ('bash', 'dash', 'node', 'env', 'cat', 'ls', 'pwd', 'id', 'uname', 'sleep', 'mkdir', 'rm',
                 'cp', 'mv', 'touch', 'printf', 'sha256sum', 'sort', 'head', 'tail', 'wc', 'sed', 'grep',
                 'find', 'make', 'ninja', links['usr/bin/python3']):
        copy(Path('/usr/bin')/name, elf=True)
    if std.parent != Path('/usr/lib'):
        raise ValueError('use /usr/bin/python3 to stage the system standard library')
    for path in sorted(std.rglob('*')):
        if path.suffix not in {'.py', '.so'} or any(s in path.parts for s in ('test', 'tests', 'idlelib', 'tkinter', 'turtledemo', 'ensurepip', 'site-packages', 'dist-packages')):
            continue
        if path.is_file() and path.resolve().is_relative_to(std):
            copy(path, elf=path.suffix == '.so')
    # The CLI and just the requested shared framework, never NuGet caches, SDK settings or profiles.
    for path in [dotnet/'dotnet', hostfxr, *sorted(runtime.iterdir())]:
        if path.name == 'libcoreclrtraceptprovider.so':  # optional LTTng integration, no tracing daemon in this image
            continue
        if path.is_file() and (path.name == 'dotnet' or path.suffix in {'.so', '.dll', '.json'}):
            copy(path, 'usr/share/dotnet/' + path.relative_to(dotnet).as_posix(), elf=path.suffix == '.so' or path.name == 'dotnet')
    for name in ('libssl.so.3', 'libcrypto.so.3', 'libz.so.1'):
        copy(lib/name, elf=True)
    for name in ('libicudata', 'libicuuc', 'libicui18n'):
        for path in sorted(lib.glob(name + '.so.*')):
            if re.fullmatch(name + r'\.so\.\d+', path.name):
                copy(path, elf=True)
    # ldd resolves the transitive ELF closure in a clean environment.
    needed = set()
    for path in sorted(dependencies):
        out = subprocess.check_output(['/usr/bin/ldd', str(path)], env={'PATH':'/usr/bin:/bin','LC_ALL':'C'}, text=True)
        if 'not found' in out:
            raise RuntimeError('missing ELF dependency for ' + path.name)
        for dep in re.findall(r'(?:^\s*|=>\s+)(/[^\s]+)\s+\(', out, re.M):
            needed.add(dep)
    for dep in sorted(needed):
        dest = 'usr' + dep if dep.startswith(('/lib/', '/lib64/')) else dep
        copy(Path(dep), dest, elf=True)
    copy(Path('/usr/share/zoneinfo/UTC'), 'usr/share/zoneinfo/UTC')
    files.update({'etc/passwd': (b'root:x:0:0:root:/root:/bin/sh\nnobody:x:65534:65534:nobody:/tmp:/bin/sh\n', 0o644),
                  'etc/group': (b'root:x:0:\nnogroup:x:65534:\n', 0o644),
                  'etc/hosts': (b'127.0.0.1 localhost\n', 0o644),
                  'etc/nsswitch.conf': (b'passwd: files\ngroup: files\nhosts: files\n', 0o644),
                  'task/exec': (runner, 0o755),
                  'task/service.py': (Path(__file__).with_name('service.py').read_bytes(), 0o444)})
    if srbk is not None:
        # Explicit toolchain input, never import a checkout, shell profile or previous execution state.
        for name in ('srbk.dll', 'Shirobako.Core.dll', 'srbk.deps.json', 'srbk.runtimeconfig.json'):
            path = srbk / name
            if path.is_symlink() or not path.is_file():
                raise ValueError('invalid Shirobako toolchain input ' + name)
            files['opt/shirobako/' + name] = (path.read_bytes(), 0o644)
        files['usr/bin/srbk'] = (b'#!/bin/sh\nexec /usr/bin/dotnet /opt/shirobako/srbk.dll "$@"\n', 0o755)
    pack.elf_check(runner, 'task-exec')
    image = pack.build_initramfs(agent=agent, argv=[b'/task/exec'], timeout=30,
                                 files=[('/' + n, b, m) for n, (b, m) in files.items()])
    extra = [('dev/shm', 0o041777, b'', (0, 0)), ('dev/urandom', 0o020666, b'', (1, 9)),
             ('dev/random', 0o020666, b'', (1, 8)), ('dev/zero', 0o020666, b'', (1, 5))]
    extra.extend((name, 0o120777, target.encode('ascii'), (0, 0)) for name, target in sorted(links.items()))
    # Linux initramfs permits a compressed base followed by a separate uncompressed input archive.
    return gzip.compress(image + pack.newc_image(extra), compresslevel=1, mtime=0)


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--agent', type=Path, required=True)
    cli.add_argument('--exec', type=Path, required=True, dest='runner')
    cli.add_argument('--dotnet-root', type=Path, default=Path(os.getenv('DOTNET_ROOT', Path.home()/'.dotnet')))
    cli.add_argument('--out', type=Path, required=True)
    cli.add_argument('--srbk', type=Path, help='optional framework-dependent Linux-compatible Shirobako output directory')
    args = cli.parse_args()
    archive = build(args.agent.read_bytes(), args.runner.read_bytes(), args.dotnet_root, args.srbk)
    args.out.write_bytes(archive)
    print('exec.cpio', len(archive), hashlib.sha256(archive).hexdigest())
