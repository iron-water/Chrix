"""Start the private G3 daemon and launch the real FumoHost workspace-session test."""
from pathlib import Path
import os
import subprocess
import sys
import argparse
import shutil
import time
import uuid

repo = Path(__file__).resolve().parents[3]
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--host", type=Path, default=repo.parent / "FuFuCode")
parser.add_argument("--bundle", type=Path, required=True)
parser.add_argument("--arch", choices=("amd64", "arm64"), default="amd64")
parser.add_argument("--manifest", type=Path, help="optional guest fixture manifest for the selected architecture")
args = parser.parse_args()
git = Path(shutil.which("git") or "git.exe").resolve(strict=True)
sys.path.insert(0, str(repo / "tests" / "machine-v1"))
from run_real import (KillOnCloseJob, _load_kernel32, assert_isolated_root,
                      build_daemon_env, probe_endpoint, token_is_elevated)
import pipewin

if token_is_elevated():
    raise SystemExit("Requires the ordinary test user.")
artifacts = (args.host / "tmp" / "artifacts-chrix-p2").resolve(strict=True)
base = artifacts / ("chrix-g4-" + uuid.uuid4().hex)
base.mkdir()
assert_isolated_root(base)
bundle = args.bundle.resolve(strict=True)
assets = bundle / "assets" / ("amd64" if args.arch == "amd64" else "")
manifest = (args.manifest or (assets / "manifest.json")).resolve(strict=True)
probe = artifacts / "bin" / "Chrix.P2.HostSession" / "release" / "FuFuCode.Extensions.Chrix.Tests.exe"
host = artifacts / "bin" / "FuFuCode.Daemon" / "release" / "FumoHost.exe"
extension = artifacts / "bin" / "FuFuCode.Extensions.Chrix" / "release"
for file in (bundle / "chrix.exe", manifest, probe, host, extension / "manifest.json"):
    if not file.is_file():
        raise SystemExit(f"Missing {file}")
key = uuid.uuid4().hex[:8]
run = base / ("host-" + key)
run.mkdir()
for leaf in ("home", "tmp", "mnt", "stage", "cache", "profile", "local", "roaming"):
    (run / leaf).mkdir()
pipe = "chrix-p2-e2e-" + key
env = build_daemon_env(run / "home", pipe, manifest, bundle, run, run / "tmp", run / "mnt", run / "stage", run / "cache", key)
env["CHRIX_PROJECTION_POOL"] = str(run / "pool")
job = KillOnCloseJob(_load_kernel32())
proc = hold = test = None
try:
    print(f"Private run: {run}", flush=True)
    with (run / "daemon.stdout.log").open("wb") as stdout, (run / "daemon.stderr.log").open("wb") as stderr:
        proc = subprocess.Popen([str(bundle / "chrix.exe"), "daemon", "--pipe", pipe, "--idle-seconds", "2"],
                                cwd=run, env=env, stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr,
                                creationflags=subprocess.CREATE_NO_WINDOW)
    if not job.assign(proc.pid):
        raise RuntimeError("Private daemon could not be assigned to the cleanup job.")
    endpoint_limit = time.monotonic() + 8
    while hold is None:
        if proc.poll() is not None or time.monotonic() >= endpoint_limit:
            raise RuntimeError("Private daemon did not start.")
        try:
            hold = pipewin.connect_pipe(pipe, 0.25)
        except (pipewin.PipeTimeout, pipewin.PipeError):
            time.sleep(0.05)
    probe_endpoint(pipewin, pipe, 3)
    test_env = env | {
        "PATH": os.pathsep.join([str(git.parent), env["PATH"]]),
        "HOME": str(run / "profile"), "USERPROFILE": str(run / "profile"),
        "LOCALAPPDATA": str(run / "local"), "APPDATA": str(run / "roaming"),
        "FUFUCODE_DATA_ROOT": str(run / "fumo"), "DOTNET_CLI_HOME": str(run),
        "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
        "NO_PROXY": "localhost,127.0.0.1",
    }
    with (run / "probe.log").open("wb") as log:
        test = subprocess.Popen([str(probe), str(run), str(host), str(extension), str(git), args.arch], cwd=run, env=test_env,
                                stdout=log, stderr=subprocess.STDOUT)
    if not job.assign(test.pid):
        raise RuntimeError("Private host test could not be assigned to the cleanup job.")
    result = test.wait(timeout=530 if args.arch == "arm64" else 360)
    lines = (run / "probe.log").read_text(encoding="utf-8", errors="replace").splitlines()
    if not result:
        for line in lines[:-6]:
            if line.startswith("PASS ") and any(text in line for text in (
                "template uses", "fork kept", "projection enumerated", "approved run_command",
                "an unbound session", "unloaded bound route", "real host lock")):
                print(line)
    print("\n".join(lines[-18:] if result else lines[-6:]))
    hold.close()
    hold = None
    code = proc.wait(timeout=18)
    print(f"Private chrixd exited with {code}.", flush=True)
    if result != 0 or code != 0:
        raise SystemExit(1)
finally:
    if hold:
        hold.close()
    if (proc and proc.poll() is None) or (test and test.poll() is None):
        job.terminate()
    job.close()
