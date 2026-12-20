#!/usr/bin/env python3
"""Build and run the chrix host integration tests (no external packages)."""
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[4]
PROJECT = HERE / 'Chrix.FuFuCode.Host.Tests.csproj'


def main():
    build = subprocess.run(
        ['dotnet', 'build', str(PROJECT), '-c', 'Release', '--nologo'],
        cwd=REPO, check=False)
    if build.returncode != 0:
        return build.returncode
    out = HERE / 'bin' / 'Release' / 'net11.0'
    exe = out / ('Chrix.FuFuCode.Host.Tests.exe' if sys.platform == 'win32' else 'Chrix.FuFuCode.Host.Tests')
    argv = [str(exe)] if exe.is_file() else ['dotnet', str(out / 'Chrix.FuFuCode.Host.Tests.dll')]
    return subprocess.run(argv, cwd=REPO, check=False).returncode


if __name__ == '__main__':
    raise SystemExit(main())
