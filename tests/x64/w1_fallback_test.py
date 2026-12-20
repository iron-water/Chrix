#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""W1 frozen-fallback gate: IL blocks, the C# interpreter and HostMath.

`Arithmetic.exe --w1-fallback` retires one fixed guest scenario once per forced tier
using only the existing engine switches:

  interpreter  EnableBlocks=false                            software reference
  il-blocks    EnableBlocks=true, EnableIl=true              frozen IL block tier
  legacy-cpu   EnableBlocks=true, EnableIl=false + HostMath  old-CPU fallback
  host-math    EnableBlocks=false + HostMath                 frozen HostMath leaves

Every run asserts that the tier really retired the scenario (block/IL/HostMath step
counters) and that registers, flags, the 800-byte packet and guest memory equal the
software reference.

Exit codes follow tests/agent-ops: 0 = every tier ran and agreed, 77 = the managed
tiers passed but chrix-device-shim.dll was not loadable (HostMath skipped), 1 = fail.
"""
import argparse
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
WORK = ROOT / '.work/w1-fallback'
PROJECT = ROOT / 'tests/x64/Arithmetic.csproj'
SHIM = 'chrix-device-shim.dll'
DEFAULT_SHIMS = (
    WORK / 'worker' / SHIM,
    ROOT / '.work/product/worker' / SHIM,
    ROOT / '.work/product' / SHIM,
)
PASS = re.compile(
    r'PASS W1 frozen fallback: (\d+) steps; interpreter / il-blocks \(il=(\d+)\) / '
    r'legacy-cpu \(block=(\d+), leaves=(\d+)\) / host-math \(leaves=(\d+)\); identical state and memory')


def build():
    runner = WORK / 'runner'
    subprocess.run(['dotnet', 'build', PROJECT, '-c', 'Release', '--artifacts-path', WORK / 'obj',
                    '-o', runner, '--nologo', '-p:NuGetAudit=false'], check=True, cwd=ROOT)
    exe = runner / ('Arithmetic.exe' if os.name == 'nt' else 'Arithmetic')
    if not exe.is_file():
        raise ValueError(f'build produced no {exe}')
    return exe


def find_shim(explicit):
    if explicit and not Path(explicit).is_file():
        raise ValueError(f'--shim {explicit} does not exist')
    candidates = [Path(explicit)] if explicit else []
    if os.environ.get('CHRIX_DEVICE_SHIM'):
        candidates.append(Path(os.environ['CHRIX_DEVICE_SHIM']))
    candidates += list(DEFAULT_SHIMS)
    for candidate in candidates:
        if candidate.is_file():
            return candidate.resolve()
    return None


def run(args):
    exe = Path(args.exe).resolve() if args.exe else build()
    shim = find_shim(args.shim)
    local = exe.parent / SHIM
    if shim:
        shutil.copyfile(shim, local)
        print(f'host math helper: {shim}')
    elif local.exists():
        local.unlink()  # a stale copy must never fake the HostMath tier
    require = bool(shim) or args.require_host_math
    argv = [str(exe), '--w1-fallback'] + (['--require-host-math'] if require else [])
    result = subprocess.run(argv, cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            text=True, encoding='utf-8', errors='replace')
    print(result.stdout.rstrip())
    if result.returncode == 77 and not require:
        print('SKIP W1 frozen fallback: HostMath helper unavailable; pass --shim <chrix-device-shim.dll>')
        return 77
    if result.returncode != 0:
        print(f'FAIL W1 frozen fallback: Arithmetic.exe --w1-fallback exited {result.returncode}')
        return 1
    match = PASS.search(result.stdout)
    if not match:
        print('FAIL W1 frozen fallback: no PASS line with the tier counters')
        return 1
    steps, il, block, legacy_leaves, math_leaves = map(int, match.groups())
    if not (steps > 0 and il > 0 and block > 0 and legacy_leaves > 0 and math_leaves > 0):
        print(f'FAIL W1 frozen fallback: a tier reported no work (il={il} block={block} '
              f'legacy-leaves={legacy_leaves} math-leaves={math_leaves})')
        return 1
    return 0


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--shim', help='chrix-device-shim.dll to copy next to the test executable')
    parser.add_argument('--exe', help='already built Arithmetic executable (skips the build)')
    parser.add_argument('--require-host-math', action='store_true',
                        help='fail instead of exiting 77 when the HostMath helper is unavailable')
    try:
        sys.exit(run(parser.parse_args()))
    except (OSError, ValueError, subprocess.CalledProcessError) as err:
        sys.exit(f'FAIL: {err}')
