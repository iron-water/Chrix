#!/usr/bin/env python3
"""Build and run the chrix-guest ISandboxExecutionService tests (no external packages)."""
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
SHELL_DIR = HERE.parent
REPO = HERE.parents[3]
PROJECT = HERE / 'ChrixFuFuCodeShell.Tests.csproj'


def main():
    build = subprocess.run(
        ['dotnet', 'build', str(PROJECT), '-c', 'Release', '--nologo'],
        cwd=REPO, check=False)
    if build.returncode != 0:
        return build.returncode
    out = HERE / 'bin' / 'Release' / 'net11.0'
    exe = out / ('ChrixFuFuCodeShell.Tests.exe' if sys.platform == 'win32' else 'ChrixFuFuCodeShell.Tests')
    argv = [str(exe)] if exe.is_file() else ['dotnet', str(out / 'ChrixFuFuCodeShell.Tests.dll')]
    return subprocess.run(argv, cwd=REPO, check=False).returncode


if __name__ == '__main__':
    raise SystemExit(main())
