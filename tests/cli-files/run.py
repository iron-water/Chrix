#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Check local CLI file compatibility against a private Windows runtime bundle."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import random
import shutil
import subprocess
import sys
import tempfile
import time
import uuid

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "sdk" / "python"))
from chrix import MachineClient, RpcError

sys.path.insert(0, str(ROOT / "tests" / "perf-matrix"))
from run import build_job_cpio


def require(ok, message):
    if not ok:
        raise AssertionError(message)


def denied(rpc, argv, code, **kwargs):
    try:
        rpc.cli_invoke(argv, "/workspace", **kwargs)
    except RpcError as error:
        require(error.code == code, f"{argv[0]}: expected {code}, got {error}")
    else:
        raise AssertionError(f"{argv[0]}: expected RPC refusal {code}")


def exercise(bundle, work):
    runtime = bundle / "worker"
    assets = bundle / "assets" / "amd64"
    manifest = json.loads((assets / "manifest.json").read_bytes())
    host = work / "local files"
    host.mkdir()
    share = host / "share"
    share.mkdir()
    cpio, initrd_sha = build_job_cpio(assets / manifest["Initrd"], """#!/bin/sh
set -eu
. /etc/os-release
[ "$ID" = ubuntu ]
printf 'cli boot wrote through 9P\\n' > /mnt/host/witness
printf 'CLI-FILES-BOOT-OK\\n'
""", host / "job initrd.cpio")
    upper = host / "overlay.ext4"
    shutil.copyfile(assets / manifest["Blank"], upper)
    name = "cli-files"
    pipe = "chrix-cli-files-" + uuid.uuid4().hex
    home = work / "home"
    env = {key: value for key, value in os.environ.items() if not key.upper().startswith("CHRIX_")}
    env.update(CHRIX_HOME=str(home), CHRIX_RUNTIME=str(runtime), CHRIX_ASSETS=str(assets / "manifest.json"),
               CHRIX_NO_AUTO_DEVDRIVE="1", CHRIX_NO_WARM_POOL="1", CHRIX_RPC_TIMING="1")
    local_env = dict(env, CHRIX_PIPE=pipe)
    exe = bundle / "chrix.exe"
    process_options = dict(cwd=work, stdin=subprocess.DEVNULL, creationflags=subprocess.CREATE_NO_WINDOW)

    def local(path):
        return str(path.relative_to(work))

    def cli(*args, check=True, timeout=20, extra_env=None):
        result = subprocess.run([exe, *args], env=dict(local_env, **(extra_env or {})),
                                capture_output=True, timeout=timeout, **process_options)
        if check:
            require(result.returncode == 0, f"{args!r} failed with {result.returncode}: {result.stderr[-1000:]!r}")
        return result

    with (work / "daemon.log").open("wb") as daemon_log:
        with subprocess.Popen([exe, "daemon", "--pipe", pipe, "--idle-seconds", "3"], env=dict(env, CHRIX_NO_JITCACHE="1"),
                              stdout=daemon_log, stderr=daemon_log, **process_options) as daemon:
            try:
                with MachineClient.connect(pipe, timeout=12) as rpc:
                    boot = ["boot", local(cpio), initrd_sha, "console=hvc0 rdinit=/init chrix.share=rw:host", "192", "jit",
                            "--arch", "amd64", "--cpus", "1", "--lower", str(assets / manifest["Root"]), manifest["RootSha"],
                            "--upper", local(upper), "--offline", "--timeout", "50", "--share-rw", local(share)]
                    raw_boot = [*boot]
                    raw_boot[1] = str(cpio)
                    denied(rpc, raw_boot, -32602)
                    raw_boot[1] = "/workspace/unused.cpio"
                    denied(rpc, raw_boot, -32602)  # raw --lower host path
                    raw_boot[1] = "/workspace/.chrix-grant-" + uuid.uuid4().hex
                    denied(rpc, raw_boot, -32005)
                    denied(rpc, ["boot", "/workspace/unused.cpio", *boot[2:6], "--kernel", "bad.dll"], -32003)
                    workspace = home / ".cli-workspace"
                    workspace.mkdir(parents=True, exist_ok=True)
                    (workspace / "egress.json").write_text(json.dumps({"upstreamCaFile": str(host / "outside.pem")}), encoding="utf-8")
                    denied(rpc, ["boot", "/workspace/unused.cpio", *boot[2:6], "--egress-policy", "/workspace/egress.json"], -32602)
                    print("PASS RPC denies bare or policy-referenced host paths, missing grants and a native kernel override", flush=True)

                    result = cli(*boot, check=False, timeout=65, extra_env={"CHRIX_NO_JITCACHE": "1"})
                    (work / "boot.out").write_bytes(result.stdout)
                    (work / "boot.err").write_bytes(result.stderr)
                    require(result.returncode == 0 and b"CLI-FILES-BOOT-OK" in result.stdout and
                            b"CHRIX-AMD64-JOB-EXIT=0" in result.stdout and b"prepare=discard_disabled" in result.stderr and
                            (share / "witness").read_bytes() == b"cli boot wrote through 9P\n", "boot failed. See boot.out and boot.err")
                    cache = host / "jit cache"
                    result = cli(*boot, check=False, timeout=65, extra_env={"CHRIX_JITCACHE_DIR": local(cache)})
                    (work / "boot-cache.out").write_bytes(result.stdout)
                    (work / "boot-cache.err").write_bytes(result.stderr)
                    require(result.returncode == 0 and b"CHRIX-AMD64-JOB-EXIT=0" in result.stdout and
                            b"prepare=cold_no_cache" in result.stderr and cache.is_dir(), "boot cache setting failed. See boot-cache logs")
                    print("PASS real amd64 boots with local initrd, lower, upper and writable 9P, using both cache settings", flush=True)

                    cli("create", name, "trusted", "--arch", "amd64", "--offline", "--ram", "192", "--share-ro", local(share))
                    with (work / "machine.log").open("wb") as guest_log:
                        with subprocess.Popen([exe, "start", name, "jit"], env=local_env, stdout=guest_log,
                                              stderr=guest_log, **process_options) as guest:
                            try:
                                deadline = time.monotonic() + 42
                                while time.monotonic() < deadline and guest.poll() is None:
                                    ready = cli("exec", name, "printf READY", "--timeout", "2", check=False, timeout=8)
                                    if ready.returncode == 0 and ready.stdout == b"READY":
                                        break
                                    time.sleep(.2)
                                else:
                                    raise AssertionError("guest did not become ready. See machine.log")
                                files(cli, rpc, name, host, home, local)
                            finally:
                                try:
                                    if guest.poll() is None:
                                        cli("stop", name, check=False, timeout=18)
                                        guest.wait(timeout=10)
                                finally:
                                    if guest.poll() is None:
                                        guest.terminate()
                                        guest.wait(timeout=5)
            finally:
                try:
                    daemon.wait(timeout=8)
                finally:
                    if daemon.poll() is None:
                        daemon.terminate()
                        daemon.wait(timeout=5)
            require(daemon.returncode == 0, "private daemon did not exit normally")


def files(cli, rpc, name, host, home, local):
    small_data = bytes(range(256)) * 256
    small = host / "small.bin"
    small.write_bytes(small_data)
    small_out = host / "small result.bin"
    require(cli("put", name, local(small), "/tmp/cli-small").stdout == b"", "put gained stdout")
    require(cli("get", name, "/tmp/cli-small", local(small_out)).stdout == b"" and small_out.read_bytes() == small_data,
            "64 KiB round trip changed bytes or legacy stdout")

    for index, data in enumerate((random.Random(517).randbytes(300017), b"")):
        source = host / f"upload {index}.bin"
        source.write_bytes(data)
        dest = host / f"download {index}.bin"
        guest_path = f"/tmp/cli-stream-{index}"
        expected = {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}
        require(json.loads(cli("upload", name, str(source), guest_path).stdout) == expected, "wrong upload receipt")
        require(json.loads(cli("download", name, guest_path, str(dest)).stdout) == expected and dest.read_bytes() == data,
                "wrong download bytes or receipt")
        require(cli("upload", name, str(source), guest_path, check=False).returncode != 0, "upload overwrote a guest file")
        require(cli("download", name, guest_path, str(small), check=False).returncode != 0 and small.read_bytes() == small_data,
                "download overwrote a local file")
    require(cli("put", name, str(host / "upload 0.bin"), "/tmp/too-big", check=False).returncode != 0, "put accepted more than 64 KiB")
    missing = host / "missing.bin"
    for command in ("get", "download"):
        require(cli(command, name, "/tmp/no-such-cli-file", str(missing), check=False).returncode != 0 and
                not missing.exists() and not list(host.glob(".chrix-part-*")), f"{command} published or leaked a partial file")
        denied(rpc, [command, name, "/tmp/cli-small", str(missing)], -32602)
    for command in ("put", "upload"):
        denied(rpc, [command, name, str(small), "/tmp/outside-attempt"], -32602)
    denied(rpc, ["upload", name, ":chrix-stdio:4", "/tmp/cli-truncated"], -32005, stdin=b"123")
    cli("put", name, local(small), "/tmp/cli-truncated")

    workspace = home / ".cli-workspace"
    workspace.mkdir(exist_ok=True)
    (workspace / "fixture.bin").write_bytes(b"virtual workspace")
    exit_code, _, _ = rpc.cli_invoke(["put", name, "/workspace/fixture.bin", "/tmp/cli-virtual"], "/workspace")
    require(exit_code == 0 and cli("exec", name, "cat /tmp/cli-virtual").stdout == b"virtual workspace", "virtual workspace copy regressed")
    print("PASS put/get/upload/download bytes, receipts, file limits, no overwrite, failed transfer cleanup and virtual workspace", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="check-", dir=args.out.resolve()))
    print(f"Evidence at {work}", flush=True)
    exercise(args.bundle.resolve(), work)
