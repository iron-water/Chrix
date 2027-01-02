#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Self-test for runtime_pack.py -- and a worked example of reusing it.

Run in WSL Ubuntu 26.04 (python3 + gcc; a real Linux .NET SDK for the probe):

    python3 -B tests/whp/runtime/test_runtime_pack.py \
        [--whp C:\\...\\chrix-whp.exe --kernel C:\\...\\bzImage] \
        [--task-init /path/to/task-init] [--exec-c /path/to/exec.c] \
        [--out DIR] [--keep]

What it does:
  1. discovery: find_dotnet_root() resolves the real Linux .NET installation
     (explicit / $DOTNET_ROOT / $HOME/.dotnet / /usr/share/dotnet / /opt/* /
     <repo>/.work/*); the no-runtime error lists every searched path (缺测).
  2. python_closure() + both python profiles resolve on the host.
  3. builds an exec-style image (`exec-demo.cpio`, plain newc cpio) with the
     reusable functions only: task-init -> /task/exec (guest/task/exec/exec.c),
     /task/exec-argv running python3 + node + dotnet + bash + sh as nobody,
     inline runtimes (payload=False) incl. the full python stdlib profile.
     The archive is packed twice and must be byte-identical.
  4. with --whp/--kernel (Windows paths) it boots that cpio in chrix-whp.exe
     (768 MiB, 2 vCPU) and asserts the decoded CHRIX_EXEC output:
     real versions, uid 65534, cwd /work, TMPDIR /tmp, exitCode 0, CHRIX_EXIT=0.
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]

sys.path.insert(0, str(HERE))
import runtime_pack as rp  # noqa: E402

EXEC_SCRIPT = (
    'printf "python=%s\\n" "$(python3 -c \'import sys,hashlib,json,decimal,sqlite3,ssl;'
    'print(sys.version.split()[0], hashlib.sha256(b"abc").hexdigest()[:8])\')"; '
    'printf "node=%s\\n" "$(node -e \'console.log(process.version)\')"; '
    'printf "dotnet=%s\\n" "$(dotnet /opt/exec/ExecProbe.dll 2>&1)"; '
    'printf "bash=%s\\n" "$(bash -c \'echo $BASH_VERSION\')"; '
    'printf "sh=%s\\n" "$(sh -c \'echo ${BASH_VERSION:-posix-sh}\')"; '
    'printf "uid=%s cwd=%s tmp=%s\\n" "$(python3 -c \'import os;print(os.getuid())\')" "$PWD" "$TMPDIR"'
)

EXEC_PROBE_CS = """using System;
using System.Globalization;
using System.Runtime.InteropServices;

internal static class Program
{
    private static int Main()
    {
        Console.WriteLine("dotnet-ok " + Environment.Version + " | "
            + RuntimeInformation.FrameworkDescription + " | cpus="
            + Environment.ProcessorCount + " | invariant="
            + (CultureInfo.CurrentCulture.Name.Length == 0));
        return 0;
    }
}
"""


class TestFailure(AssertionError):
    pass


def check(condition, message):
    if not condition:
        raise TestFailure(message)


def win_to_wsl(path: str) -> str:
    match = re.match(r"^([A-Za-z]):[\\/](.*)$", path)
    if not match:
        return path
    return "/mnt/%s/%s" % (match.group(1).lower(), match.group(2).replace("\\", "/"))


def wsl_to_win(path: Path) -> str:
    text = str(Path(path).resolve())
    match = re.match(r"^/mnt/([A-Za-z])/(.*)$", text)
    if not match:
        raise TestFailure("cannot convert to a Windows path: %s" % text)
    return "%s:\\%s" % (match.group(1).upper(), match.group(2).replace("/", "\\"))


def test_discovery(repo) -> dict:
    root = rp.find_dotnet_root(repo=repo)
    version = rp.pick_dotnet_version(root)
    check((root / "shared" / "Microsoft.NETCore.App" / version).is_dir(),
          "dotnet root has the picked runtime: %s %s" % (root, version))
    candidates = rp.dotnet_candidates(repo=repo)
    home_candidate = Path(os.path.expanduser("~")) / ".dotnet"
    check(home_candidate in candidates, "candidates include $HOME/.dotnet")
    # no-runtime error must list every searched path and say 缺测, never fake one
    saved = rp.dotnet_candidates
    searched = [Path("/nonexistent/dotnet-a"), Path("/nonexistent/dotnet-b")]
    try:
        rp.dotnet_candidates = lambda *a, **k: list(searched)
        try:
            rp.find_dotnet_root()
            raise TestFailure("find_dotnet_root should have failed")
        except rp.PackError as exc:
            text = str(exc)
            check("缺测" in text and "/nonexistent/dotnet-a" in text and "/nonexistent/dotnet-b" in text,
                  "missing-runtime error lists searched paths: %s" % text)
    finally:
        rp.dotnet_candidates = saved
    csc = rp.pick_csc(root)
    ref = rp.pick_ref_pack(root, version)
    print("discovery: dotnet root=%s runtime=%s csc=%s ref=%s" % (root, version, csc.name, ref.name))
    return {"root": str(root), "version": version}


def test_python_closure() -> dict:
    info = rp.python_closure()
    check(info["name"].startswith("python3."), "python binary name %s" % info["name"])
    check(len(info["files"]) >= 40, "minimal closure has >= 40 files: %d" % len(info["files"]))
    stdlib_files = rp._python_stdlib_files(info["stdlib"], info["platstdlib"])
    check(len(stdlib_files) > 500, "stdlib profile has > 500 files: %d" % len(stdlib_files))
    print("python: %s (%s) minimal=%d files stdlib=%d files" % (
        info["version"], info["name"], len(info["files"]), len(stdlib_files)))
    return {"version": info["version"], "name": info["name"]}


def parse_newc_headers(cpio: bytes) -> dict:
    """(name -> {mode, uid, gid, rdev}) from a newc archive."""
    out = {}
    off = 0
    while True:
        check(cpio[off:off + 6] == b"070701", "newc magic at %d" % off)
        fields = [int(cpio[off + 6 + i * 8: off + 14 + i * 8], 16) for i in range(13)]
        name_len, size = fields[11], fields[6]
        name = cpio[off + 110: off + 110 + name_len - 1].decode("ascii")
        off += 110 + name_len
        off += -off % 4
        if name == "TRAILER!!!":
            return out
        out[name] = {"mode": fields[1], "uid": fields[2], "gid": fields[3],
                     "rdev": (fields[9], fields[10]), "size": size}
        off += size
        off += -off % 4


def test_pack_features(work: Path) -> None:
    """pack_rootfs options: extra dirs/owners/symlinks/devices, plain vs gzip."""
    root = work / "mini"
    stage = rp.Stage(root / "stage")
    stage.write("a/b.txt", b"hello\n", 0o644)
    stage.write("bin/tool", b"#!/bin/sh\necho hi\n", 0o755)
    plain = root / "mini.cpio"
    info = rp.pack_rootfs(stage, plain, required={"a/b.txt", "work", "data"},
                          dirs={"work": 0o040755, "work/cache": 0o040700},
                          owners={"work": (65534, 65534), "a/b.txt": (65534, 65534)},
                          symlinks={"data": "a", "usr/bin": "/bin"},
                          devices={"dev/testnull": (0o020666, (1, 3))})
    check(info["compression"] == "none" and info["bytes"] == info["cpioBytes"], "plain cpio stats")
    headers = parse_newc_headers(plain.read_bytes())
    check(headers["a/b.txt"]["uid"] == 65534 and headers["a/b.txt"]["gid"] == 65534, "owners applied")
    check(headers["work"]["mode"] == 0o040755 and headers["work"]["uid"] == 65534, "extra dir + owner")
    check(headers["work/cache"]["mode"] == 0o040700, "nested extra dir mode")
    check(headers["bin/tool"]["mode"] == 0o100755, "exec bit preserved")
    check(headers["data"]["mode"] == 0o120777 and headers["data"]["size"] == 1, "symlink entry")
    check(headers["dev/testnull"]["mode"] == 0o020666 and headers["dev/testnull"]["rdev"] == (1, 3),
          "char device rdev")
    check(headers["tmp"]["mode"] == 0o041777 and headers["dev/port"]["rdev"] == (1, 4),
          "default dirs/devices still present")
    gz = root / "mini.cpio.gz"
    info_gz = rp.pack_rootfs(stage, gz, dirs={"work": 0o040755, "work/cache": 0o040700},
                             owners={"work": (65534, 65534), "a/b.txt": (65534, 65534)},
                             symlinks={"data": "a", "usr/bin": "/bin"},
                             devices={"dev/testnull": (0o020666, (1, 3))})
    check(info_gz["compression"] == "gzip" and info_gz["bytes"] < info_gz["cpioBytes"], "gzip by suffix")
    import gzip as _gzip
    check(_gzip.decompress(gz.read_bytes()) == plain.read_bytes(), "gzip unpacks to the same cpio")
    check(info_gz["cpioSha256"] == info["cpioSha256"], "gzip and plain share the cpio hash")
    print("pack features: plain=%d B gzip=%d B (owners/dirs/symlinks/devices ok)" % (
        info["bytes"], info_gz["bytes"]))


def find_first(*candidates):
    for candidate in candidates:
        if candidate and Path(candidate).exists():
            return Path(candidate)
    return None


def build_exec_demo(repo: Path, args, work: Path) -> dict:
    task_init = find_first(args.task_init, repo / ".work/guest-task/task-init",
                           repo / ".work/whp-assets/guest-task/task-init")
    exec_c = find_first(args.exec_c, repo / "guest/task/exec/exec.c")
    if task_init is None or exec_c is None:
        print("SKIP: exec-demo needs task-init (%s) and guest/task/exec/exec.c (%s); "
              "pass --task-init/--exec-c" % (task_init, exec_c))
        return {"skipped": True}

    if work.exists():
        shutil.rmtree(work)
    stage = rp.Stage(work / "stage")
    build = work / "build"
    build.mkdir(parents=True)

    rp.stage_task_init(stage, agent=task_init, argv=["/task/exec"], timeout=30)
    exec_bytes = rp.compile_static_c(exec_c, out_dir=build / "exec", name="task-exec", opt="-Os")
    stage.write("task/exec", exec_bytes, 0o755)
    stage.write("task/exec-argv", rp.encode_argv(["/bin/sh", "-c", EXEC_SCRIPT]), 0o644)
    rp.stage_minimal_etc(stage)

    meta = rp.stage_runtimes(stage, payload=False, python_profile="stdlib", repo=repo,
                             dotnet_root=args.dotnet_root, build_dir=build)
    version = meta["dotnet"]["runtimeVersion"]
    probe_src = work / "ExecProbe.cs"
    probe_src.write_text(EXEC_PROBE_CS, encoding="utf-8")
    dll = rp.compile_dotnet_exe(Path(meta["dotnet"]["root"]), source=probe_src,
                                out_dir=build / "probe", name="ExecProbe.dll",
                                runtime_version=version)
    stage.write("opt/exec/ExecProbe.dll", dll, 0o644)
    stage.write("opt/exec/ExecProbe.runtimeconfig.json",
                rp.runtimeconfig_bytes(version, sockets_http=False), 0o644)

    out = work / "exec-demo.cpio"
    required = {"init", "task/argv", "task/timeout", "task/exec", "task/exec-argv",
                "usr/bin/node", "usr/bin/bash", "usr/bin/dash", "usr/bin/sh",
                "usr/bin/python3", "usr/bin/" + meta["python"]["name"],
                "usr/bin/dotnet", "usr/share/dotnet/dotnet",
                "usr/share/dotnet/host/fxr/%s/libhostfxr.so" % version,
                "usr/lib64/ld-linux-x86-64.so.2",
                "opt/exec/ExecProbe.dll", "opt/exec/ExecProbe.runtimeconfig.json"}
    info = rp.pack_rootfs(stage, out, python_bin_name=meta["python"]["name"], required=required)

    # same stage packed a second time -> identical bytes (deterministic)
    again = work / "exec-demo.again.cpio"
    info2 = rp.pack_rootfs(stage, again, python_bin_name=meta["python"]["name"])
    check(info["sha256"] == info2["sha256"] and info["sha256"] == rp.sha256_file(out),
          "two packs differ: %s vs %s" % (info["sha256"], info2["sha256"]))
    again.unlink()
    check(info["compression"] == "none", "exec-demo.cpio is a plain cpio")

    # rootfs tmpfs is 50% of guest RAM: report the recommended minimum guest RAM
    content = stage.total_bytes()
    rootfs_mib = content / rp.MIB
    recommended = int((content * 2 + 128 * rp.MIB + rp.MIB - 1) // rp.MIB)
    print("exec-demo: %d files, rootfs %.1f MiB -> %s (%d bytes, %d entries, sha256=%s)" % (
        len(stage.files), rootfs_mib, out.name, info["bytes"], info["entries"], info["sha256"]))
    print("exec-demo: inline runtimes need guest RAM >= %d MiB (rootfs tmpfs = 50%% of RAM)" % recommended)
    print("exec-demo: python profile=%s (%d files, %.1f MiB)" % (
        meta["python"]["profile"], meta["python"]["stdlibFiles"],
        meta["python"]["stdlibBytes"] / rp.MIB))
    return {"skipped": False, "cpio": str(out), "info": info,
            "version": version, "recommended_mib": recommended,
            "python": meta["python"], "node": meta["node"]["version"],
            "bash": meta["shells"]["bash"]["version"],
            "rootfs_bytes": content}


def run_whp_boot(whp_win: str, kernel_win: str, initrd_win: str, memory_mib=768,
                 timeout_ms=60000) -> str:
    whp_wsl = win_to_wsl(whp_win)
    cmdline = "console=ttyS0 quiet nokaslr panic=1 rdinit=/init"
    argv = [whp_wsl, "--kernel", kernel_win, "--initrd", initrd_win,
            "--memory-mib", str(memory_mib), "--cpus", "2", "--no-stdin",
            "--timeout-ms", str(timeout_ms), "--cmdline", cmdline]
    result = subprocess.run(argv, capture_output=True, text=True, timeout=timeout_ms / 1000.0 + 30)
    text = (result.stdout or "") + "\n" + (result.stderr or "")
    return text.replace("\r", "")


def test_exec_demo_boot(demo: dict, args) -> None:
    if demo.get("skipped"):
        return
    if not args.whp and not args.kernel:
        print("SKIP: exec-demo boot (pass --whp <chrix-whp.exe> --kernel <bzImage>, Windows paths)")
        return
    check(args.whp and args.kernel, "both --whp and --kernel are needed for the boot test")
    initrd_win = wsl_to_win(Path(demo["cpio"]))
    text = run_whp_boot(args.whp, args.kernel, initrd_win)
    lines = text.split("\n")
    check("CHRIX_READY" in lines, "exec-demo boot: CHRIX_READY missing")
    exec_lines = [l for l in lines if l.startswith("CHRIX_EXEC=")]
    check(bool(exec_lines), "exec-demo boot: CHRIX_EXEC missing; tail=%s" % lines[-12:])
    result = json.loads(exec_lines[-1].split("=", 1)[1])
    check(result.get("exitCode") == 0, "exec-demo exitCode=%r output=%r" % (
        result.get("exitCode"), result.get("output")))
    check(result.get("truncated") is False, "exec-demo output truncated")
    check(result.get("cpus") == 2, "exec-demo cpus=%r" % result.get("cpus"))
    output = base64.b64decode(result["output"]).decode("utf-8", "replace")
    expected = {
        "python": "python=%s " % demo["python"]["version"],
        "node": "node=%s" % demo["node"],
        "dotnet": "dotnet=dotnet-ok %s | .NET %s | cpus=2 | invariant=True" % (
            demo["version"], demo["version"]),
        "bash": "bash=%s" % demo["bash"],
        "sh": "sh=posix-sh",
        "who": "uid=65534 cwd=/work tmp=/tmp",
    }
    for key, needle in expected.items():
        check(needle in output, "exec-demo output lacks %s %r:\n%s" % (key, needle, output))
    check("python=%s " % demo["python"]["version"] in output and
          re.search(r"python=\S+ [0-9a-f]{8}", output) is not None,
          "python stdlib probe printed version + sha256 prefix:\n%s" % output)
    exit_lines = [l for l in lines if re.match(r"^CHRIX_EXIT=\d{1,3}$", l)]
    check(bool(exit_lines) and exit_lines[-1] == "CHRIX_EXIT=0",
          "exec-demo boot: CHRIX_EXIT=%r" % (exit_lines[-1:] or "missing"))
    print("exec-demo boot: PASS (%s, %d bytes output)" % (initrd_win, len(output)))
    for line in output.strip().splitlines():
        print("  " + line)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="test_runtime_pack.py",
                                     description="Self-test for runtime_pack.py")
    parser.add_argument("--out", type=Path, default=None,
                        help="work dir (default <repo>/.work/whp-runtime/exec-demo)")
    parser.add_argument("--task-init", type=Path, default=None)
    parser.add_argument("--exec-c", type=Path, default=None)
    parser.add_argument("--dotnet-root", type=Path, default=None)
    parser.add_argument("--whp", help="chrix-whp.exe as a Windows path (for the boot test)")
    parser.add_argument("--kernel", help="bzImage as a Windows path (for the boot test)")
    parser.add_argument("--keep", action="store_true", help="keep the stage/build tree")
    args = parser.parse_args(argv)

    work = (args.out or (REPO / ".work" / "whp-runtime" / "exec-demo")).resolve()
    try:
        discovery = test_discovery(REPO)
        python_info = test_python_closure()
        test_pack_features(work)
        demo = build_exec_demo(REPO, args, work)
        if demo.get("skipped"):
            print("RESULT: partial (exec-demo skipped)")
            return 2
        test_exec_demo_boot(demo, args)
        if not args.keep and (work / "stage").exists():
            pass  # keep the stage for inspection; it lives under .work only
        print("RESULT: PASS  dotnet=%s python=%s" % (discovery["version"], python_info["version"]))
        return 0
    except (TestFailure, rp.PackError) as exc:
        print("RESULT: FAIL  %s" % exc)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
