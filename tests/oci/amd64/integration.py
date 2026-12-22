# SPDX-License-Identifier: GPL-2.0-or-later
# Local G5 integration driver. All machine state and subprocess logs are private.
import argparse
import hashlib
import http.client
import io
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import tarfile
import sys
import time
import uuid

G5 = Path(__file__).resolve().parents[3]
LOCAL = G5 / ".work/product-v1/g5"
ASSETS = LOCAL.parent / "docker-assets"
BUNDLE = LOCAL / "full"
FIXTURE = LOCAL / "fixture"
MANIFEST_PIN = "1d7a2b6528ee3a611766a25e98e4b0f239223c1c0b801896c09812aaa8197999"
PROVENANCE_PIN = "9f4109d94d4461937a8d74604d5c4966ca82a8e726bce322f220e58e7ea75593"
NAME = "g5-engine"

sys.path.insert(0, str(G5 / "sdk/python"))
sys.path.insert(0, str(G5 / "tools/docker"))
from chrix import MachineClient, ChrixError
from context import register
sys.path.insert(0, str(G5 / "tests/oci/amd64"))
from smoke import windows_listener


def need(ok, reason):
    if not ok:
        raise RuntimeError(reason)


def desktop_observation(docker):
    """Opt-in liveness check. Only query Docker Desktop's local Linux pipe."""
    env = {key: value for key, value in os.environ.items() if not key.upper().startswith('DOCKER_')}

    def output(*argv):
        return subprocess.check_output([str(docker), *argv], env=env, text=True, timeout=15).strip()

    current = output('context', 'show')
    endpoint = output('context', 'inspect', 'desktop-linux', '--format', '{{.Endpoints.docker.Host}}')
    need(endpoint == 'npipe:////./pipe/dockerDesktopLinuxEngine', 'expected a local Docker Desktop context')
    identity = output('--host', endpoint, 'info', '--format', '{{.ID}}')
    need(current and identity and identity != '<no value>', 'Docker Desktop is not ready')
    return (current, endpoint, identity)


def legacy_load_input(work):
    # Retain the pinned OCI blobs byte for byte, with a Docker archive index for
    # the guest's classic overlay2 image store.
    stock = ASSETS / "images/busybox/1.38.0/busybox-1.38.0-amd64.oci.tar"
    tar_pin = "54a86fe45b78ef0aa65eb289179ae18f82ec5ba680e348203276f32738afa22e"
    config_id = "62fb3ecf4ae7be92598fb8f9baabdfe99be22799b3785ae9eb8e84969982ecc8"
    layer_id = "0fbb91084aa0b4193020582db25b9cd84a56fb1cb6eb0cadd5b365d2da7004c4"
    with stock.open("rb") as stream:
        need(hashlib.file_digest(stream, "sha256").hexdigest() == tar_pin, "BusyBox tar differs from the independently recorded pin")
    archive = work / "busybox-classic.docker.tar"
    shutil.copyfile(stock, archive)
    index = json.dumps([dict(Config="blobs/sha256/" + config_id, RepoTags=["busybox:1.38.0"],
        Layers=["blobs/sha256/" + layer_id])], separators=(",", ":")).encode()
    with tarfile.open(archive, "a") as tar:
        manifest = tarfile.TarInfo("manifest.json")
        manifest.size = len(index)
        tar.addfile(manifest, io.BytesIO(index))
    return archive, "sha256:" + config_id


def runtime_cases(work, common, client, instance, endpoint, port, record, fork_only=False, restart_only=False):
    docker = ASSETS / "cli/docker.exe"
    config = work / "docker-offline-runtime"
    plugins = config / "cli-plugins"
    plugins.mkdir(parents=True)
    for name in ("docker-compose.exe", "docker-buildx.exe"):
        shutil.copyfile(ASSETS / "cli" / name, plugins / name)
    environment = dict(common["env"], DOCKER_CONFIG=str(config), DOCKER_CONTEXT="chrix-engine")
    # register receives a private endpoint whose identity was read back from chrixd.
    process_prefix = [docker, "--config", config, "--context", "chrix-engine"]
    register(docker, config, dict(endpoints=[dict(mode="engine", contextName="chrix-engine", endpoint=endpoint)], use=None))
    transcript = work / "docker-runtime.log"

    def cli(*arguments, timeout=45, ok=True):
        result = subprocess.run([*process_prefix, *arguments], **(common | {"env": environment}),
            capture_output=True, timeout=timeout, text=True, encoding="utf-8", errors="replace")
        with transcript.open("a", encoding="utf-8") as log:
            log.write(f"{arguments[:2]} exit={result.returncode}\n" +
                (result.stdout + result.stderr).replace(str(work), "<scratch>") + "\n")
        if ok:
            need(result.returncode == 0, f"Docker {arguments[:2]} exited {result.returncode}")
        return result

    def guest(name, iid, *argv):
        code, stdout, stderr = client.exec_run(name, argv, expected_id=iid, capture_stdout=True,
            capture_stderr=True, timeout=35, timeout_ms=28000)
        with transcript.open("a", encoding="utf-8") as log:
            log.write(f"{name}: {argv[:3]} exit={code}\n" + (stdout + stderr).decode(errors="replace") + "\n")
        need(code == 0, f"guest {name} {argv[:3]} exited {code}")
        return stdout.decode().strip()

    def case(label, run):
        try:
            record(label, run())
            return True
        except (RuntimeError, AssertionError, OSError, KeyError, ValueError, ChrixError, subprocess.SubprocessError) as exc:
            record(label, dict(failed=str(exc).replace(str(work), "<scratch>")))
            return False

    archive, image_id = legacy_load_input(work)
    image = "busybox:1.38.0"
    cli("image", "load", "--input", archive, timeout=120)
    need(cli("image", "inspect", "--format", "{{.Id}}", image).stdout.strip() == image_id, "loaded image config digest mismatch")
    need(cli("run", "--pull=never", "--rm", image, "echo", "engine-real").stdout.strip() == "engine-real", "first container returned the wrong data")
    record("pinnedImageRun", dict(imageId=image_id, exit=0))

    def binds():
        for mode in ("rw", "ro", "denied"):
            source = work / mode
            guest_args = image, "sh", "-c", "printf bind-witness > /share/witness"
            if mode == "ro":
                mount = "--mount", f"type=bind,source={source},target=/share,readonly"
            else:
                mount = "-v", f"{source}:/share:rw"
            result = cli("run", "--pull=never", "--rm", *mount, *guest_args, ok=False)
            actual = source / "witness"
            if mode == "rw":
                need(result.returncode == 0 and actual.read_text() == "bind-witness", "approved rw mount failed")
            else:
                need(result.returncode != 0 and not actual.exists(), f"{mode} mount unexpectedly wrote")
                if mode == "denied":
                    need(re.search(r"grant|denied|approval", result.stderr, re.I), "ungranted bind did not produce an approval denial")
        return dict(rw="host write observed", ro="write refused", denied="admission refused")

    def compose():
        spec = work / "compose-offline.json"
        server = "mkdir -p /www; printf compose-peer >/www/index.html; exec httpd -f -p 8080 -h /www"
        spec.write_text(json.dumps({"services": {
            "peer": {"image": image, "command": ["sh", "-ec", server]},
            "front": {"image": image, "command": ["sleep", "3600"]}}}), encoding="utf-8")
        prefix = "compose", "--project-name", "g5offline", "--file", str(spec)
        try:
            cli(*prefix, "up", "-d", "--pull", "never", "--no-build", timeout=100)
            deadline = time.monotonic() + 20
            while True:
                reply = cli(*prefix, "exec", "-T", "front", "wget", "-qO-", "http://peer:8080/", ok=False)
                if reply.returncode == 0 and reply.stdout == "compose-peer":
                    return dict(services=2, dns="peer", value=reply.stdout, fixtureSha256=hashlib.sha256(spec.read_bytes()).hexdigest())
                need(time.monotonic() < deadline, "Compose service-name request did not return its witness")
                time.sleep(.5)
        finally:
            record("composeCleanup", cli(*prefix, "down", "--timeout", "2", ok=False).returncode)

    results = [] if fork_only or restart_only else [case("mountPolicy", binds), case("stockComposeDns", compose)]

    def restart():
        name = "g5durable"
        volume = "g5durabledata"
        created = False
        try:
            cid = cli("create", "--pull=never", "--name", name, "-v", f"{volume}:/data", image,
                "sh", "-ec", "printf persists >/data/witness").stdout.strip()
            created = True
            cli("start", "-a", name)
            command = ('pid=$(cat /run/chrix-docker/dockerd.pid); case "$pid" in ""|*[!0-9]*) exit 2;; esac; '
                       'test "$(readlink /proc/$pid/exe)" = /usr/bin/dockerd && kill -TERM "$pid" && printf %s "$pid"')
            old = guest(NAME, instance, "/bin/sh", "-ec", command)
            started = time.monotonic()
            deadline = started + 180
            while True:
                fresh = guest(NAME, instance, "/bin/sh", "-c", "cat /run/chrix-docker/dockerd.pid 2>/dev/null || true")
                if fresh.isdecimal() and fresh != old:
                    try:
                        if cli("version", "--format", "{{.Server.Version}}", ok=False, timeout=8).returncode == 0:
                            break
                    except subprocess.TimeoutExpired:
                        pass
                if time.monotonic() >= deadline:
                    guest(NAME, instance, "/bin/sh", "-c", "systemctl status chrix-docker --no-pager || true; journalctl -b -u chrix-docker -n 60 --no-pager || true")
                    raise RuntimeError("restarted guest dockerd did not recover within 180 s")
                time.sleep(.5)
            record("daemonRecoverySeconds", round(time.monotonic() - started, 3))
            need(cli("inspect", "--format", "{{.Id}}", name).stdout.strip() == cid, "daemon restart lost the container identity")
            data = cli("run", "--pull=never", "--rm", "-v", f"{volume}:/data:ro", image, "cat", "/data/witness")
            need(data.stdout == "persists", "daemon restart lost the named-volume content")
            return dict(previousDockerdPid=old, currentDockerdPid=fresh, containerId=cid, volumeWitness=data.stdout)
        finally:
            if created:
                record("restartContainerCleanup", cli("rm", "-f", name, ok=False).returncode)
                record("restartVolumeCleanup", cli("volume", "rm", volume, ok=False).returncode)

    if not fork_only:
        results.append(case("daemonRestartPersistence", restart))

    def live_fork():
        name = "g5forkwitness"
        volume = name + "data"
        code = "mkdir -p /www; printf fork-parent >/www/index.html; printf parent >/data/witness; exec httpd -f -p 8080 -h /www"
        ids = {}
        child = "g5-engine-child"
        cid = ""
        ctr = ("/usr/bin/ctr", "--address", "/run/chrix-docker/containerd.sock", "--namespace", "moby", "tasks")

        def task(machine, iid):
            rows = guest(machine, iid, *ctr, "list").splitlines()
            row = next((s.split() for s in rows if s.split()[0] == cid), [])
            need(len(row) == 3 and row[2] == "RUNNING", "containerd did not report the specific running task")
            return int(row[1])

        def fetch(address):
            connection = http.client.HTTPConnection("127.0.0.1", address, timeout=2)
            try:
                connection.request("GET", "/", headers={"Connection": "close"})
                response = connection.getresponse()
                return response.status == 200 and response.read() == b"fork-parent"
            except (OSError, http.client.HTTPException):
                return False
            finally:
                connection.close()

        try:
            cid = cli("run", "-d", "--pull=never", "--name", name, "-p", f"127.0.0.1:{port}:8080",
                "-v", f"{volume}:/data", image, "sh", "-ec", code).stdout.strip()
            need(re.fullmatch(r"[a-f0-9]{64}", cid), "Docker did not return a stable container ID")
            deadline = time.monotonic() + 10
            while not fetch(port):
                need(time.monotonic() < deadline, "Windows parent loopback did not reach the container")
                time.sleep(.25)
            parent_pid = task(NAME, instance)
            record("forkParent", dict(container=cid, guestPid=parent_pid, loopback=port))
            collision = name + "collision"
            cli("create", "--pull=never", "--name", collision, "-p", f"127.0.0.1:{port}:8080", image, "sleep", "20")
            try:
                conflict = cli("start", collision, ok=False)
                need(conflict.returncode != 0 and re.search(r"in use|occupied|collision|conflict|already", conflict.stderr, re.I),
                    "a second authorized reservation did not receive a fixed-port collision")
                need(cli("inspect", "--format", "{{.State.Running}}", collision).stdout.strip() == "false", "conflicting container started")
                record("fixedPortCollision", dict(rejected=True, workloadNotStarted=True))
            finally:
                record("collisionCleanup", cli("rm", "-f", collision, ok=False).returncode)
            result = client.snapshot_fork(NAME, child, kind="live", expected_id=instance, timeout=160)
            child_id = ids[child] = result["instanceId"]
            child_pid = task(child, child_id)
            need(child_id != instance and child_pid == parent_pid, "fork did not resume the same actual running task")
            exec_args = (*ctr, "exec", "--exec-id")
            probe = lambda *argv: guest(child, child_id, *exec_args, uuid.uuid4().hex, cid, *argv)
            need(probe("/bin/sh", "-ec", "cat /data/witness; wget -qO- http://127.0.0.1:8080/") == "parentfork-parent", "child did not read inherited data and live HTTP")
            probe("/bin/sh", "-ec", "printf child >/data/witness")
            need(probe("/bin/cat", "/data/witness") == "child", "child volume write missing")
            need(cli("exec", name, "cat", "/data/witness").stdout == "parent", "child write reached the parent volume")
            need(client.call("docker.endpoints", {}, timeout=5)["endpoints"][0]["endpoint"] == endpoint and fetch(port), "fork changed the parent endpoint")
            cli("stop", "--time", "1", name)
            need(not windows_listener(port), "a Windows listener survived parent container stop")
            need(probe("/bin/sh", "-ec", "wget -qO- http://127.0.0.1:8080/") == "fork-parent", "parent stop affected child workload")
            # live-restore keeps the witness alive even after dockerd exits. Stop the
            # specific child workload before systemd waits for this namespace's PID 1.
            guest(child, child_id, *ctr, "kill", "--signal", "SIGKILL", cid)
            return dict(childId=child_id, retainedGuestPid=child_pid, isolatedVolume=True, parentEndpointRetained=True,
                childHasNoInheritedWindowsListener=True)
        finally:
            for child_name, child_id in ids.items():
                try:
                    record("forkChildCleanup", client.machine_stop(child_name, expected_id=child_id, timeout=120))
                except ChrixError as exc:
                    record("forkChildCleanup", str(exc))
            record("forkContainerCleanup", cli("rm", "-f", name, ok=False).returncode if cid else "not created")
            record("forkVolumeCleanup", cli("volume", "rm", volume, ok=False).returncode if cid else "not created")

    if not restart_only:
        results.append(case("liveFork", live_fork))
    need(all(results), "offline runtime cases had failures")


def debug_builds(work, common, client, instance, endpoint, record):
    docker = ASSETS / "cli/docker.exe"
    config = work / "docker-build-debug"
    plugins = config / "cli-plugins"
    plugins.mkdir(parents=True)
    shutil.copyfile(ASSETS / "cli/docker-buildx.exe", plugins / "docker-buildx.exe")
    register(docker, config, dict(endpoints=[dict(mode="engine", contextName="chrix-engine", endpoint=endpoint)], use=None))
    context = work / "build"
    context.mkdir()
    shutil.copyfile(FIXTURE / "engine-probe.elf", context / "witness")
    (context / "Dockerfile").write_text('FROM scratch\nCOPY witness /probe\nENTRYPOINT ["/probe"]\n')
    for label, build, kit in (("legacy", ["build"], "0"),):
        with (work / ("build-" + label + ".log")).open("wb") as log:
            environment = dict(common["env"], DOCKER_CONFIG=str(config), DOCKER_BUILDKIT=kit)
            try:
                result = subprocess.run([docker, "--debug", "--config", config, "--context", "chrix-engine", *build,
                    "--network=none", "--pull=false", "--platform", "linux/amd64", "-t", "g5-debug:" + label, context],
                    **(common | {"env": environment}), stdout=log, stderr=subprocess.STDOUT, timeout=32)
                record("build-" + label, result.returncode)
                inspect = subprocess.run([docker, "--config", config, "--context", "chrix-engine", "image", "inspect",
                    "--format", "{{.Id}}", "g5-debug:" + label], **(common | {"env": environment}), stdout=log,
                    stderr=subprocess.STDOUT, timeout=10)
                record("build-image-" + label, inspect.returncode)
            except subprocess.TimeoutExpired:
                record("build-" + label, "timed out after 32 s")
    code, stdout, stderr = client.exec_run(NAME, ["/bin/sh", "-c", "journalctl -b -u chrix-docker.service -n 100 --no-pager"],
        expected_id=instance, capture_stdout=True, capture_stderr=True, timeout=35, timeout_ms=28000)
    (work / "build-guest-journal.log").write_bytes(stdout + stderr)
    record("buildGuestJournal", code)


def main():
    global ASSETS, FIXTURE, MANIFEST_PIN, PROVENANCE_PIN
    args = argparse.ArgumentParser()
    args.add_argument("--assets", type=Path, default=ASSETS)
    args.add_argument("--fixture", type=Path, default=FIXTURE)
    args.add_argument("--manifest-sha256", default=MANIFEST_PIN)
    args.add_argument("--provenance-sha256", default=PROVENANCE_PIN)
    args.add_argument("--smoke", action="store_true")
    args.add_argument("--require-desktop", action="store_true",
                      help="compare the running local Docker Desktop engine and selected context before, during and after smoke")
    args.add_argument("--foreground-broker", action="store_true")
    args.add_argument("--runtime", action="store_true")
    args.add_argument("--build-debug", action="store_true")
    args.add_argument("--bundle", type=Path, default=BUNDLE)
    cases = args.add_mutually_exclusive_group()
    cases.add_argument("--fork-only", action="store_true")
    cases.add_argument("--restart-only", action="store_true")
    args = args.parse_args()
    ASSETS = args.assets.resolve(strict=True)
    FIXTURE = args.fixture.resolve(strict=True)
    MANIFEST_PIN, PROVENANCE_PIN = args.manifest_sha256, args.provenance_sha256
    for file, pin in (("manifest.json", MANIFEST_PIN), ("engine-provenance.json", PROVENANCE_PIN)):
        need(hashlib.sha256((FIXTURE / file).read_bytes()).hexdigest() == pin, "unexpected " + file)
    bundle = args.bundle.resolve(strict=True)
    need(bundle.is_relative_to(LOCAL), "runtime bundle must be a private G5 copy")
    kernel = bundle / "x64/chrix-kernel.dll"
    token = uuid.uuid4().hex
    work = LOCAL / ("check-" + token[:12])
    work.mkdir()
    for part in ("home", "stage", "temp", "cache", "mount", "rw", "ro", "denied"):
        (work / part).mkdir()
    profile = work / "engine.json"
    with socket.socket() as local:
        local.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        local.bind(("127.0.0.1", 0))
        port = local.getsockname()[1]
    profile.write_text(json.dumps(dict(name=NAME, manifest=str(FIXTURE / "manifest.json"),
        manifestSha256=MANIFEST_PIN, provenance=str(FIXTURE / "engine-provenance.json"),
        provenanceSha256=PROVENANCE_PIN, kernel=str(kernel), ramMiB=1024, cpus=2,
        ports=[dict(protocol="tcp", hostPort=0), dict(protocol="tcp", hostPort=port)], shares=[
            dict(hostPath=str(work / mode), mode=mode) for mode in ("rw", "ro")])), encoding="utf-8")
    pipe = "chrix-engine-probe-rpc-" + token
    endpoint = "npipe:////./pipe/chrix-engine-probe-" + token
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith(
        ("CHRIX_", "DOCKER_", "COMPOSE_", "BUILDKIT_", "BUILDX_", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"))}
    env.update(CHRIX_HOME=str(work / "home"), CHRIX_PIPE=pipe, CHRIX_RUNTIME=str(bundle / "worker"),
        CHRIX_STAGE_ROOT=str(work / "stage"), CHRIX_SHARED_CACHE=str(work / "cache"),
        CHRIX_MOUNT_ROOT=str(work / "mount"), CHRIX_CACHE_PIPE="chrix-g5-empty-" + token,
        CHRIX_NO_AUTO_DEVDRIVE="1", CHRIX_NO_WARM_POOL="1", CHRIX_VERIFY_STRICT="1",
        CHRIX_JITCACHE_DIR=str(work / "cache"),
        CHRIX_NO_LARGE_PAGES="1", TEMP=str(work / "temp"), TMP=str(work / "temp"),
        PYTHONDONTWRITEBYTECODE="1", DOTNET_EnableDiagnostics="0")
    chrix = bundle / "chrix.exe"
    common = dict(cwd=work, env=env, stdin=subprocess.DEVNULL)
    stages = {}

    def record(stage, value):
        stages[stage] = value
        (work / "stages.json").write_text(json.dumps(stages, indent=2) + "\n", encoding="utf-8")
        print(stage, value, flush=True)

    record("run", dict(scratch=work.name, endpoint=endpoint))
    if args.require_desktop:
        need(args.smoke, '--require-desktop needs --smoke')
        desktop = desktop_observation(ASSETS / 'cli/docker.exe')
        record('desktopBefore', True)
    provision = subprocess.run([chrix, "engine", "provision", profile, "--confirm"], **common,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=110)
    (work / "provision.stderr").write_bytes(provision.stderr)
    if provision.returncode:
        raise RuntimeError(f"provision exited {provision.returncode}")
    receipt = json.loads(provision.stdout)
    instance = receipt["instanceId"]
    record("provision", dict(buildId=receipt["buildId"], instanceId=instance))
    stack = []
    client = None

    def start(role, *argv):
        with (work / (role + ".stdout")).open("wb") as out, (work / (role + ".stderr")).open("wb") as err:
            process = subprocess.Popen([chrix, *argv], **common, stdout=out, stderr=err)
        stack.append((role, process))
        return process

    try:
        daemon = start("daemon", "daemon", "--idle-seconds", "6", "--pipe", pipe, "--docker-engine", NAME)
        client = MachineClient.connect(pipe, connect_timeout=10)
        record("initialCapabilities", sorted(client.capabilities))
        if args.foreground_broker:
            broker = start("broker", "--internal-app", "live", "start", NAME)
            deadline = time.monotonic() + 115
            while broker.poll() is None and time.monotonic() < deadline:
                try:
                    state = client.machine_get(NAME, expected_id=instance, timeout=5)
                    if state.get("state") == "running":
                        break
                except ChrixError:
                    pass
                time.sleep(.5)
            else:
                raise RuntimeError(f"foreground machine failed, exit={broker.poll()}")
        else:
            state = client.machine_start(NAME, expected_id=instance, timeout=120)
        record("machine", state)
        deadline = time.monotonic() + 165
        while daemon.poll() is None and time.monotonic() < deadline:
            visible = client.call("docker.endpoints", {}, timeout=5)
            if visible == {"endpoints": [{"mode": "engine", "contextName": "chrix-engine", "endpoint": endpoint}]}:
                break
            time.sleep(1)
        else:
            code, output, error = client.exec_run(NAME, ["/bin/sh", "-c", "uname -r; systemctl status chrix-docker.service --no-pager; journalctl -b -u chrix-docker.service --no-pager | sed -n '1,140p;141q'"],
                expected_id=instance, capture_stdout=True, capture_stderr=True, timeout=45, timeout_ms=35000)
            (work / "guest-engine-diagnostic.log").write_bytes(output + error)
            raise RuntimeError(f"Engine endpoint never available, guest diagnostic exit={code}")
        record("engineEndpoint", visible)
        smoke_exit = 0
        if args.build_debug:
            debug_builds(work, common, client, instance, endpoint, record)
        if args.smoke:
            command = [sys.executable, "-B", G5 / "tests/oci/amd64/smoke.py", "--docker", ASSETS / "cli/docker.exe",
                "--scratch", work, "--fixture", FIXTURE, "--kernel", kernel, "--manifest-sha256", MANIFEST_PIN,
                "--provenance-sha256", PROVENANCE_PIN, "--probe-id", token, "--cli-plugins", ASSETS / "cli",
                "--fixed-port", str(port), "--disposable-engine-confirmed"]
            with (work / "docker-smoke.log").open("wb") as out:
                result = subprocess.run(command, **common, stdout=out, stderr=subprocess.STDOUT, timeout=450)
            smoke_exit = result.returncode
            record("stockClientSmoke", smoke_exit)
            if args.require_desktop:
                need(desktop_observation(ASSETS / 'cli/docker.exe') == desktop, 'Desktop changed while Chrix was active')
                record('desktopDuring', True)
        if args.runtime or args.fork_only or args.restart_only:
            runtime_cases(work, common, client, instance, endpoint, port, record, args.fork_only, args.restart_only)
        need(smoke_exit == 0, "stock client smoke failed")
    finally:
        try:
            if client is not None:
                try:
                    state = client.machine_stop(NAME, expected_id=instance, timeout=120)
                    record("machineCleanup", state)
                except ChrixError as exc:
                    record("machineCleanup", str(exc))
                finally:
                    client.close()
        finally:
            for role, process in reversed(stack):
                try:
                    exit_code = process.wait(timeout=9)
                except subprocess.TimeoutExpired:
                    process.terminate()
                    exit_code = process.wait(timeout=5)
                record(role + "Exit", exit_code)
            record("remainingStageEntries", len(list((work / "stage").iterdir())))
            phases=[]
            for log in (work / "home").rglob("*.log"):
                if log.is_file() and log.stat().st_size < 1024*1024:
                    phases.extend(line[:135] for line in log.read_text(encoding="utf8",errors="replace").splitlines()
                                  if line.startswith(("[live] checkpoint failed op=", "[live] capture failed:")))
            if phases: record("checkpointPhases", phases[:6])
    if "liveFork" in stages:
        child = stages.get("forkChildCleanup")
        need(isinstance(child, dict) and child.get("state") == "stopped" and
             child.get("instanceId") == stages["liveFork"]["childId"], "fork child shutdown was not confirmed")
    for stage, result in stages.items():
        if stage.endswith("Cleanup") and stage not in ("forkChildCleanup", "machineCleanup"):
            need(result == 0, f"{stage} failed with {result}")
    need(stages.get("daemonExit") == 0 and stages.get("brokerExit", 0) == 0 and not stages["remainingStageEntries"] and
         isinstance(stages.get("machineCleanup"), dict) and stages["machineCleanup"]["state"] == "stopped",
         "incomplete G5 shutdown")
    if args.require_desktop:
        need(desktop_observation(ASSETS / 'cli/docker.exe') == desktop, 'Desktop changed after Chrix shutdown')
        record('desktopAfter', True)


if __name__ == "__main__":
    main()
