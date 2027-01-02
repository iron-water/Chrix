#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Build the deterministic test initramfs for the Chrix WHP runtime test.

Run on the WSL Ubuntu 26.04 build host (python3 + gcc + the local .NET 11 SDK):

    python3 -B tests/whp/runtime/build_initrd.py --out <dir> [--agent <task-init>]

The reusable runtime discovery / staging / packing lives in runtime_pack.py;
this script is the test image itself:

  /init                       guest/task task-init (static x86-64 PID 1 agent)
  /task/argv, /task/timeout   /bin/sh /rt/guest.sh, 60 s
  /rt/rt-http                 static C loopback HTTP service (payload/rt-http.c)
  /rt/rt-mount                static C tmpfs mounter for the streamed payloads
  /rt/guest.sh                dash orchestrator (payload/guest.sh)
  /rt/probes/*, /rt/py, /rt/node, /rt/app   runtime probes
  /rt/payload/{dotnet,node}.rtp.gz          gzip RTP1 payloads (streamed in guest)
  /usr/share/dotnet + /usr/bin/dotnet       real installed .NET 11 runtime + host
  /usr/bin/node                             real host node (debug symbols stripped)
  /usr/bin/python3.14 (+ python3 symlink)   real host python + minimal stdlib closure
  /usr/bin/bash, /usr/bin/dash (+ sh link)  real host shells
  /usr/lib/..., /usr/lib64/ld-linux-...     shared-library closure reported by ldd

Nothing is downloaded and no host state is modified.  Every byte is derived from
the inputs above, timestamps/uids are fixed, entries are sorted, the C services
and the C# probe are compiled twice and compared, the cpio is packed twice and
compared, and the archive is gzip-compressed with mtime=0.  Output:

  <out>/initrd.cpio.gz   bootable initramfs (gzip newc cpio)
  <out>/manifest.json    hashes, real host runtime versions and expected values
  <out>/stage/           staged rootfs tree (kept unless --drop-stage)
  <out>/build/           intermediate build products
"""
from __future__ import annotations

import argparse
import datetime as _dt
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
PAYLOAD = HERE / "payload"
MIB = 1024 * 1024

sys.path.insert(0, str(HERE))
import runtime_pack as rp  # noqa: E402


def build(args) -> int:
    out = (args.out or (REPO / ".work" / "whp-runtime")).resolve()
    agent = (args.agent or (REPO / ".work" / "guest-task" / "task-init")).resolve()
    node_src = Path(args.node)
    python_src = Path(args.python)
    bash_src = Path(args.bash)
    dash_src = Path(args.dash)

    for label, path in (("task-init", agent), ("node", node_src), ("python", python_src),
                        ("bash", bash_src), ("dash", dash_src)):
        if not path.exists():
            rp.fail("%s not found: %s" % (label, path))

    out.mkdir(parents=True, exist_ok=True)
    stage_dir = out / "stage"
    build_dir = out / "build"
    if stage_dir.exists():
        shutil.rmtree(stage_dir)
    if build_dir.exists():
        shutil.rmtree(build_dir)
    stage_dir.mkdir(parents=True)
    build_dir.mkdir(parents=True)
    stage = rp.Stage(stage_dir)

    # ---- /init, /task/argv, /task/timeout ----------------------------------
    init_meta = rp.stage_task_init(stage, agent=agent, argv=["/bin/sh", "/rt/guest.sh"],
                                   timeout=60)

    # ---- /rt/rt-http: static C loopback HTTP service -----------------------
    rt_src = PAYLOAD / "rt-http.c"
    rt_src_bytes = rt_src.read_bytes()
    match = re.search(rb'#define\s+RT_HTTP_VERSION\s+"([^"]+)"', rt_src_bytes)
    if not match:
        rp.fail("rt-http.c has no RT_HTTP_VERSION define")
    rt_version = match.group(1).decode("ascii")
    rt_build = rp.sha256_bytes(rt_src_bytes)[:16]
    rt_bin = rp.compile_static_c(rt_src, out_dir=build_dir / "rt-http", name="rt-http",
                                 cppflags=['-DRT_HTTP_BUILD="%s"' % rt_build])
    stage.write("rt/rt-http", rt_bin, 0o755)

    # ---- /rt/rt-mount: sized tmpfs for streamed runtime payloads -----------
    mount_meta = rp.stage_mount_tool(stage, out_dir=build_dir / "rt-mount")

    # ---- real .NET 11 runtime + probe --------------------------------------
    dotnet_root = rp.find_dotnet_root(args.dotnet_root, repo=REPO)
    dotnet_version = rp.pick_dotnet_version(dotnet_root, args.dotnet_version)
    dotnet_meta = rp.stage_dotnet(stage, root=dotnet_root, version=dotnet_version,
                                  payload=True)
    csc = rp.pick_csc(dotnet_root)
    ref_dir = rp.pick_ref_pack(dotnet_root, dotnet_version)
    probe_src = PAYLOAD / "dotnet" / "RuntimeProbe.cs"
    probe_bytes = rp.compile_dotnet_exe(dotnet_root, source=probe_src,
                                        out_dir=build_dir / "rtprobe",
                                        name="RuntimeProbe.dll",
                                        ref_dir=ref_dir, runtime_version=dotnet_version)
    stage.write("rt/app/RuntimeProbe.dll", probe_bytes, 0o644)
    stage.write("rt/app/RuntimeProbe.runtimeconfig.json",
                rp.runtimeconfig_bytes(dotnet_version), 0o644)

    # ---- real python3 + minimal stdlib closure ------------------------------
    py_meta = rp.stage_python(stage, path=python_src, profile="minimal")
    python_name = py_meta["name"]

    # ---- real node (debug symbols stripped for the 384 MiB budget) ----------
    node_meta = rp.stage_node(stage, path=node_src, payload=True, build_dir=build_dir)

    # ---- real bash + dash ---------------------------------------------------
    shells_meta = rp.stage_shells(stage, bash=bash_src, dash=dash_src)

    # ---- payload scripts ----------------------------------------------------
    stage.write("rt/guest.sh", (PAYLOAD / "guest.sh").read_bytes(), 0o755)
    stage.write("rt/probes/bash.sh", (PAYLOAD / "probes" / "bash.sh").read_bytes(), 0o755)
    stage.write("rt/probes/sh.sh", (PAYLOAD / "probes" / "sh.sh").read_bytes(), 0o755)
    stage.write("rt/py/probe.py", (PAYLOAD / "probes" / "probe.py").read_bytes(), 0o644)
    stage.write("rt/node/probe.js", (PAYLOAD / "probes" / "probe.js").read_bytes(), 0o644)
    rp.stage_unpacker(stage)
    rp.stage_minimal_etc(stage)

    # ---- host-side check: staged python only sees its staged stdlib ---------
    env = dict(__import__("os").environ)
    env["PYTHONHOME"] = str(stage_dir / "usr")
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    staged_python = stage_dir / "usr" / "bin" / python_name
    check = subprocess.run([str(staged_python), "-S", "-B", str(stage_dir / "rt/py/probe.py"), "--help"],
                           capture_output=True, text=True, env=env)
    if check.returncode != 0 or "usage: probe.py" not in check.stdout:
        rp.fail("staged python cannot import its closure with PYTHONHOME=%s:\n%s\n%s" % (
            env["PYTHONHOME"], check.stdout[-800:], check.stderr[-800:]))
    check = subprocess.run([str(staged_python), "-S", "-B", str(stage_dir / "rt/unpack.py"), "--help"],
                           capture_output=True, text=True, env=env)
    if check.returncode != 0 or "usage: unpack.py" not in check.stdout:
        rp.fail("staged python cannot run unpack.py:\n%s\n%s" % (
            check.stdout[-800:], check.stderr[-800:]))
    check = subprocess.run([str(staged_python), "-S", "-B", "-c",
                            "import json, socket, time, argparse, gzip, zlib; print('PY_STAGE_OK')"],
                           capture_output=True, text=True, env=env)
    if check.returncode != 0 or "PY_STAGE_OK" not in check.stdout:
        rp.fail("staged python import probe failed:\n%s\n%s" % (
            check.stdout[-800:], check.stderr[-800:]))

    # ---- pack (deterministic, packed twice and compared) --------------------
    required = {"init", "task/argv", "task/timeout", "rt/guest.sh", "rt/rt-http",
                "rt/rt-mount", "rt/probes/bash.sh", "rt/probes/sh.sh", "rt/py/probe.py",
                "rt/node/probe.js", "rt/unpack.py",
                "rt/payload/dotnet.rtp.gz", "rt/payload/node.rtp.gz",
                "rt/app/RuntimeProbe.dll", "rt/app/RuntimeProbe.runtimeconfig.json",
                "usr/bin/bash", "usr/bin/dash", "usr/bin/sh",
                "usr/bin/python3", "usr/bin/python3.14", "usr/bin/dotnet",
                "usr/lib64/ld-linux-x86-64.so.2"}
    initrd_path = out / "initrd.cpio.gz"
    pack = rp.pack_rootfs(stage, initrd_path, python_bin_name=python_name, required=required)
    payloads = {"dotnet": dotnet_meta["payload"], "node": node_meta["payload"]}
    all_libs = sorted(set(dotnet_meta["libs"]) | set(node_meta["libs"]) |
                      set(py_meta["libs"]) | set(shells_meta["libs"]))

    manifest = {
        "schema": "chrix.whp-runtime.image.v1",
        "createdAtUtc": _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "image": {
            "path": "initrd.cpio.gz",
            "bytes": pack["bytes"],
            "sha256": pack["sha256"],
            "entries": pack["entries"],
            "cpioBytes": pack["cpioBytes"],
            "cpioSha256": pack["cpioSha256"],
            "compression": "gzip mtime=0 level=9 (Python gzip.compress)",
        },
        "reproducible": {
            "packMatches": True,
            "rtHttpCompileMatches": True,
            "dotnetProbeCompileMatches": True,
        },
        "rtHttp": {"version": rt_version, "build": rt_build,
                   "sourceSha256": rp.sha256_bytes(rt_src_bytes)},
        "rtMount": {"sourceSha256": mount_meta["sourceSha256"],
                    "binarySha256": mount_meta["sha256"]},
        "runtimes": {
            "dotnet": {
                "root": dotnet_meta["root"],
                "runtimeVersion": dotnet_meta["runtimeVersion"],
                "hostSha256": dotnet_meta["hostSha256"],
                "runtimeFiles": dotnet_meta["runtimeFiles"],
                "runtimeBytes": dotnet_meta["runtimeBytes"],
                "probeDllSha256": rp.sha256_bytes(probe_bytes),
                "csc": str(csc),
                "refPack": str(ref_dir),
            },
            "node": {
                "source": node_meta["source"],
                "version": node_meta["version"],
                "originalSha256": node_meta["originalSha256"],
                "originalBytes": node_meta["originalBytes"],
                "sha256": node_meta["sha256"],
                "bytes": node_meta["bytes"],
                "stripped": node_meta["stripped"],
            },
            "python": {
                "source": py_meta["source"],
                "version": py_meta["version"],
                "sha256": py_meta["sha256"],
                "stdlibFiles": py_meta["stdlibFiles"],
                "stdlibBytes": py_meta["stdlibBytes"],
            },
            "bash": shells_meta["bash"],
            "dash": shells_meta["dash"],
            "taskInit": {"source": str(agent), "sha256": init_meta["agentSha256"]},
        },
        "expected": {
            "dotnet": dotnet_version,
            "node": node_meta["version"],
            "python": py_meta["version"],
            "bash": shells_meta["bash"]["version"],
            "sh": "posix-sh",
            "rtHttpVersion": rt_version,
            "rtHttpBuild": rt_build,
        },
        "payloads": payloads,
        "stage": {
            "files": len(stage.files),
            "bytes": stage.total_bytes(),
            "entries": [stage.files[name] for name in sorted(stage.files)],
        },
    }
    manifest_path = rp.write_manifest(out / "manifest.json", manifest)

    if args.drop_stage:
        shutil.rmtree(stage_dir)
    shutil.rmtree(build_dir)

    print("build_initrd: staged %d files, %.1f MiB" % (len(stage.files), stage.total_bytes() / MIB))
    print("build_initrd: rt-http %s build=%s sha256=%s" % (
        rt_version, rt_build, rp.sha256_bytes(rt_bin)[:16]))
    print("build_initrd: dotnet %s (%d files, %.1f MiB) probe sha256=%s" % (
        dotnet_version, dotnet_meta["runtimeFiles"], dotnet_meta["runtimeBytes"] / MIB,
        rp.sha256_bytes(probe_bytes)[:16]))
    print("build_initrd: node %s (stripped %.1f -> %.1f MiB)" % (
        node_meta["version"], node_meta["originalBytes"] / MIB, node_meta["bytes"] / MIB))
    print("build_initrd: payloads dotnet %.1f MiB raw -> %.1f MiB gz, node %.1f MiB raw -> %.1f MiB gz" % (
        payloads["dotnet"]["rawBytes"] / MIB, payloads["dotnet"]["bytes"] / MIB,
        payloads["node"]["rawBytes"] / MIB, payloads["node"]["bytes"] / MIB))
    print("build_initrd: python %s (%d stdlib files, %.1f MiB)" % (
        py_meta["version"], py_meta["stdlibFiles"], py_meta["stdlibBytes"] / MIB))
    print("build_initrd: bash %s, dash sha256=%s" % (
        shells_meta["bash"]["version"], shells_meta["dash"]["sha256"][:16]))
    print("build_initrd: libraries %d, entries %d" % (len(all_libs), pack["entries"]))
    print("build_initrd: initrd %s bytes=%d sha256=%s" % (
        initrd_path, pack["bytes"], pack["sha256"]))
    print("build_initrd: manifest %s" % manifest_path)
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="build_initrd.py",
        description="Build the deterministic Chrix WHP runtime test initramfs (newc cpio + gzip).")
    parser.add_argument("--out", type=Path, help="output directory (default: <repo>/.work/whp-runtime)")
    parser.add_argument("--agent", type=Path, help="static task-init (default: <repo>/.work/guest-task/task-init)")
    parser.add_argument("--dotnet-root", type=Path, help="dotnet installation root (default: auto-discovery)")
    parser.add_argument("--dotnet-version", help="Microsoft.NETCore.App version (default: newest 11.x)")
    parser.add_argument("--node", type=Path, default=Path("/usr/bin/node"))
    parser.add_argument("--python", type=Path, default=Path("/usr/bin/python3"))
    parser.add_argument("--bash", type=Path, default=Path("/usr/bin/bash"))
    parser.add_argument("--dash", type=Path, default=Path("/usr/bin/dash"))
    parser.add_argument("--drop-stage", action="store_true", help="remove <out>/stage after packing")
    args = parser.parse_args(argv)
    try:
        return build(args)
    except rp.PackError as exc:
        print("build_initrd: error: %s" % exc, file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
