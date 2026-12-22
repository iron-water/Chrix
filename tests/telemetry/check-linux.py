#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Compile only patched P7 Linux source using a matching existing Kbuild.

Args: immutable vendor worktree, Kbuild output, and configured kernel source.
Temporary source/header copies are written only under this test directory.
"""
from pathlib import Path
import runpy
import shlex
import subprocess
import sys

vendor, kout, kenv = [Path(x).resolve() for x in sys.argv[1:4]]
only = set(sys.argv[4:])  # optional relative C files for one-object verification
here = Path(__file__).resolve().parent
source = here.parent.parent / "native/g3"
patch = runpy.run_path(str(source / "event-kernel.py"))
checked = patch["install"](vendor, check=True, return_blobs=True)
tmp = here / ".scratch/linux"
tmp.mkdir(exist_ok=True, parents=True)
for rel, content in checked.items():
    out = tmp / rel
    out.parent.mkdir(exist_ok=True, parents=True)
    out.write_bytes(content)

count = 0
for rel in checked:
    name = Path(rel)
    if name.suffix != ".c" or only and rel not in only:
        continue
    old = name if name.name != "chrix_event.c" else Path("fs/read_write.c")
    cmd = kout / old.parent / ("." + old.stem + ".o.cmd")
    raw = next(line for line in cmd.read_text().splitlines() if line.startswith("savedcmd_")).split(" := ", 1)[1]
    args = shlex.split(raw)
    end = args.index("-c")
    if not args[end + 2].endswith(str(old.with_suffix(".o"))) or Path(args[end + 3]) != kenv / old:
        raise ValueError("unexpected Kbuild command: " + str(cmd))
    args = [v for v in args[:end] if not v.startswith("-Wp,-MMD,")]
    args[1:1] = ["-I" + str(tmp / "arch/wasm/include"), "-I" + str(tmp / "include"), "-I" + str(kenv / name.parent)]
    args += ["-fsyntax-only", "-Werror", str(tmp / name)]
    print(f"P7 checking {rel}", flush=True)
    subprocess.run(args, cwd=kout, check=True, timeout=8)
    count += 1
if count == 0 or only and count != len(only):
    raise ValueError("missing P7 C translation unit")
print(f"P7: {count} Linux translation units passed scoped syntax checks")
