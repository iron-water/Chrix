# SPDX-License-Identifier: GPL-2.0-or-later
"""Explicit G5 client smoke on an already provisioned, disposable engine machine.

Uses stock Docker/Compose/Buildx against chrix-engine only. No registry or user
Docker config, VM lifecycle, grant creation, Desktop or fork operations.
"""
import argparse
import http.client
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time
import uuid

from inputs import digest, local, need, pin
from prepare import elf

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2] / "tools/docker"))
from context import current_sid, fresh, plan, register  # noqa: E402


def fixture(a):
    root = a.fixture.resolve(strict=True)
    manifest = local(root, "manifest.json")
    provenance = local(root, "engine-provenance.json")
    pin(manifest, a.manifest_sha256, "engine fixture manifest")
    pin(provenance, a.provenance_sha256, "engine provenance")
    m, p = (json.loads(f.read_bytes()) for f in (manifest, provenance))
    need(m["Version"] == 1 and m["Architecture"] == p["architecture"] == "amd64" and p["kernelProfile"] == "containers"
         and p["fixtureManifestSha256"] == a.manifest_sha256 and re.fullmatch(r"[0-9a-f]{12}", p["buildId"]), "wrong AMD64 engine asset set")
    for key in ("Root", "Initrd", "Blank"):
        need(Path(m[key]).name == m[key], f"wrong {key} asset filename")
        pin(local(root, m[key]), m[key + "Sha"], key)
    pin(a.kernel, p["kernelSha256"], "candidate kernel")
    binary = local(root, "engine-probe.elf")
    pin(binary, p["witnessSha256"], "workload ELF")
    elf(binary)
    return binary, p


def retry(check, why):
    deadline = time.monotonic() + 10
    while not check():
        need(time.monotonic() < deadline, why)
        time.sleep(.25)


def responds(port):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
    try:
        conn.request("GET", "/", headers={"Connection": "close"})
        with conn.getresponse() as response:
            return response.status == 200 and response.read(12) == b"chrix-amd64"
    except (OSError, http.client.HTTPException):
        return False
    finally:
        conn.close()


def windows_listener(port):
    table = subprocess.check_output(["netstat.exe", "-an", "-p", "TCP"], timeout=5, text=True, errors="replace")
    local = {f"127.0.0.1:{port}", f"0.0.0.0:{port}"}
    # An IPv4 listening row has no peer. TIME_WAIT rows keep the original peer.
    return any(len(row) >= 4 and row[0] == "TCP" and row[1] in local and row[2] == "0.0.0.0:0"
               for row in (line.split() for line in table.splitlines()))


def smoke(a):
    binary, ident = fixture(a)
    need(os.name == "nt" and a.docker.name.lower() == "docker.exe", "stock Windows CLI is required")
    docker = a.docker.resolve(strict=True)
    work = a.scratch.resolve(strict=True)
    binds = {k: (work / k).resolve(strict=True) for k in ("rw", "ro", "denied")}
    need(all(b.parent == work and b.name == k and b.is_dir() and not (work / k).is_symlink()
             and not (work / k).is_junction() and all(c not in str(b) for c in ('\r', '\n', ','))
             for k, b in binds.items()), "requires existing sibling fixture directories (rw, ro, denied), without redirects")
    selected = plan(current_sid(), "unknown", False)
    endpoint = selected["endpoints"][0]
    if a.probe_id:
        need(re.fullmatch(r"[0-9a-f]{32}", a.probe_id), "expected the private Engine listener nonce")
        endpoint["endpoint"] = "npipe:////./pipe/chrix-engine-probe-" + a.probe_id
    config = fresh(a.scratch)
    if a.cli_plugins:
        plugins = config / "cli-plugins"
        plugins.mkdir()
        for name in ("docker-compose.exe", "docker-buildx.exe"):
            shutil.copyfile(local(a.cli_plugins.resolve(strict=True), name), plugins / name)
    run = "chrp3" + uuid.uuid4().hex[:12]
    ctx = config / "build"; ctx.mkdir()
    (ctx / "witness").write_bytes(binary.read_bytes())
    (ctx / "Dockerfile").write_bytes(b'FROM scratch\nCOPY --chmod=0755 witness /probe\nENTRYPOINT ["/probe"]\n')
    tag = "chrix-p3-witness:" + run
    compose = config / "compose.json"
    spec = {"services": {"front": {"image": tag, "command": ["serve"], "platform": "linux/amd64"},
                         "peer": {"image": tag, "command": ["serve"], "platform": "linux/amd64"}}}
    compose.write_text(json.dumps(spec, sort_keys=True), encoding="utf-8")
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith(("DOCKER_", "COMPOSE_", "BUILDX_", "BUILDKIT_"))}
    env.update(DOCKER_CONFIG=str(config), DOCKER_CONTEXT="chrix-engine", DOCKER_BUILDKIT="1")
    prefix = [str(docker), "--config", str(config), "--context", "chrix-engine"]
    project = ("compose", "--project-name", run, "--file", str(compose))
    stamped = {"status": "client-smoke-incomplete", "endpoint": endpoint, "buildId": ident["buildId"], "assets": {
        "manifestSha256": a.manifest_sha256, "provenanceSha256": a.provenance_sha256, "witnessSha256": ident["witnessSha256"],
        "dockerfileSha256": digest(ctx / "Dockerfile"), "composeSha256": digest(compose), "base": "scratch (no external OCI base)"},
        "results": {}, "cleanup": {}, "notCovered": ["verified running bundle identity", "non-scratch base image input", "Desktop coexistence",
        "guest vsock logs", "daemon restart durability", "live fork and related listener retention"]}
    attempted, built = False, False
    test = "register"

    def cli(*args, ok=True, timeout=90, compat=False):
        e = dict(env, DOCKER_API_VERSION="1.48") if compat else env
        started = time.monotonic()
        observation = {"stage": test, "command": args[0], "timeoutSeconds": timeout}
        try:
            r = subprocess.run([*prefix, *args], cwd=config, env=e, text=True, encoding="utf-8", errors="replace",
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)
            observation["exit"] = r.returncode
        finally:
            observation["seconds"] = round(time.monotonic() - started, 3)
            stamped.setdefault("timings", []).append(observation)
        if ok and r.returncode:
            detail = r.stderr.replace(str(work), "<scratch>").replace(str(config), "<config>").strip()[:1000]
            raise ValueError(f"{test} exited with {r.returncode}: {detail}")
        return r

    def done(key):
        stamped["results"][key] = "pass"

    # Exercise preservation using a non-default selection in our disposable
    # config. Never open this context's unconnected pipe or a Desktop pipe.
    def local_context(*args):
        clean = {k: v for k, v in env.items() if k != 'DOCKER_CONTEXT'}
        return subprocess.check_output([str(docker), '--config', str(config), 'context', *args],
                                       cwd=config, env=clean, text=True, timeout=12).strip()

    try:
        previous = 'prior-' + run
        local_context('create', previous, '--docker', 'host=npipe:////./pipe/' + previous)
        local_context('use', previous)
        prior = local_context('inspect', previous)
        need(local_context('show') == previous, 'could not select a non-default test context')
        register(docker, config, selected)
        need(local_context('show') == previous and local_context('inspect', previous) == prior,
             'registration changed the existing selection or its metadata')
        done('preserve-existing-context')
        test = "endpoint"
        endpoint_meta = json.loads(cli("context", "inspect", "chrix-engine").stdout)
        need(endpoint_meta[0]["Endpoints"]["docker"]["Host"] == endpoint["endpoint"], "context endpoint mismatch")
        version = json.loads(cli("version", "--format", "{{json .}}").stdout)
        compatible = json.loads(cli("version", "--format", "{{json .}}", compat=True).stdout)
        server = compatible["Server"]
        need(server["Os"] == "linux" and server["Arch"] == "amd64", "not the Linux AMD64 guest")
        min_api, max_api = (tuple(map(int, server[k].split('.'))) for k in ("MinAPIVersion", "ApiVersion"))
        need(min_api <= (1, 48) <= max_api, "API 1.48 not in actual server range")
        stamped["versions"] = {"Docker": version["Client"]["Version"], "server": server["Version"], "min": server["MinAPIVersion"],
                               "max": server["ApiVersion"], "explicit": "1.48", "compose": cli("compose", "version", "--short").stdout.strip(),
                               "buildx": cli("buildx", "version").stdout.strip()}
        done(test)
        test = "buildkit-driver"
        driver = cli("buildx", "inspect", "chrix-engine", "--timeout", "8s").stdout
        need(re.search(r"^Driver:\s+docker\s*$", driver, re.M), "the context does not select the guest's embedded BuildKit")
        done(test)
        test = "offline-build"
        built = True
        def record_progress(raw):
            if isinstance(raw, bytes):
                raw = raw.decode("utf-8", "replace")
            detail = (raw or "").replace(str(config), "<config>").replace(str(work), "<scratch>")
            (config / "build-progress.log").write_text(detail, encoding="utf-8")
        try:
            build = cli("buildx", "build", "--builder", "chrix-engine", "--progress=plain", "--network=none", "--pull=false",
                        "--platform", "linux/amd64", "--tag", tag, str(ctx), timeout=180, ok=False)
        except subprocess.TimeoutExpired as failure:
            record_progress((failure.stdout or b"") + (failure.stderr or b""))
            raise ValueError(f"stock Buildx timed out after {failure.timeout} seconds") from None
        record_progress(build.stdout + build.stderr)
        need(build.returncode == 0, f"stock Buildx exited with {build.returncode}")
        stamped["assets"]["buildImageId"] = cli("image", "inspect", "--format", "{{.Id}}", tag).stdout.strip()
        done(test)
        test = "loopback-and-collision"
        attempted = True
        requested_port = str(a.fixed_port) if a.fixed_port else ""
        cli("run", "--pull=never", "--name", run, "-d", "-p", f"127.0.0.1:{requested_port}:8080", tag, "serve")
        mapped = json.loads(cli("inspect", "--format", "{{json .NetworkSettings.Ports}}", run).stdout)["8080/tcp"]
        need(len(mapped) == 1 and mapped[0]["HostIp"] == "127.0.0.1", "wrong Windows endpoint projection")
        port = int(mapped[0]["HostPort"])
        need(1024 <= port <= 65535 and (not a.fixed_port or port == a.fixed_port), "bad projected host port")
        retry(lambda: responds(port), "projected loopback route did not reach workload")
        cli("create", "--pull=never", "--name", run + "hit", "-p", f"127.0.0.1:{port}:8080", tag, "serve")
        conflict = cli("start", run + "hit", ok=False)
        need(conflict.returncode and re.search(r"\b(occupied|in use|collision|conflict|already)\b", conflict.stderr, re.I), "conflicting fixed port was not explicitly rejected")
        cli("stop", "--time", "1", run)
        stopped = json.loads(cli("inspect", "--format", "{{json .NetworkSettings.Ports}}", run).stdout) or {}
        need(not stopped.get("8080/tcp"), "stopped workload retained Windows port projection")
        # Only readiness is retried. Stop must withdraw the listener before its response.
        need(not windows_listener(port), "Windows listener remained after Docker stop")
        stamped["assets"]["publishedPort"] = port
        done(test)
        test = "mount-policy"
        file = run + ".txt"
        evidence_path = binds["rw"] / file
        need(not evidence_path.exists(), "fresh bind fixture expected")
        cli("run", "--pull=never", "--rm", "-v", f"{binds['rw']}:/share:rw", tag, "write", "/share/" + file, run)
        need(evidence_path.read_text(encoding="ascii") == run, "read-write bind did not update Windows file")
        ro = cli("run", "--pull=never", "--rm", "--mount", f"type=bind,source={binds['ro']},target=/share,readonly", tag, "write", "/share/" + file, run, ok=False)
        ro_created = (binds["ro"] / file).exists()
        stamped["assets"]["readOnlyProbe"] = {"exit": ro.returncode, "created": ro_created}
        if ro.returncode != 42 or ro_created:
            detail = ro.stderr.replace(str(work), "<scratch>").replace(str(config), "<config>").strip()[:500]
            raise ValueError(f"expected guest write denial 42, got {ro.returncode}, file created={ro_created} {detail}")
        denied = cli("create", "--pull=never", "--name", run + "deny", "-v", f"{binds['denied']}:/share:rw", tag, "serve", ok=False)
        need(denied.returncode and re.search(r"\b(grant|denied|approval|does not allow)\b", denied.stderr, re.I)
             and not (binds["denied"] / file).exists(), "ungranted bind was not explicitly rejected")
        done(test)
        test = "compose-dns"
        cli(*project, "up", "-d", "--pull", "never", "--no-build", timeout=120)
        retry(lambda: cli(*project, "exec", "-T", "front", "/probe", "check", "peer", ok=False).returncode == 0, "Compose fixture did not resolve/serve peer")
        done(test)
        need(local_context('show') == previous and local_context('inspect', previous) == prior,
             'client workloads changed the previous context')
        done('preserve-after-workloads')
        stamped["status"] = "client-smoke-pass-not-g5"
    except (OSError, ValueError, KeyError, IndexError, subprocess.SubprocessError) as e:
        stamped["results"][test] = {"result": "fail", "errorType": type(e).__name__}
        if isinstance(e, ValueError):
            print(str(e), file=sys.stderr)
        raise SystemExit(f"P3 client smoke failed at {test}; inspect the redacted evidence in the isolated config") from None
    finally:
        if attempted:
            for label, args in (("project", (*project, "down", "--timeout", "2")),
                                ("containers", ("rm", "-f", run, run + "hit", run + "deny"))):
                try:
                    command = cli(*args, ok=False)
                    stamped["cleanup"][label] = command.returncode
                except (OSError, subprocess.SubprocessError):
                    stamped["cleanup"][label] = "failed"
        if built:
            try:
                stamped["cleanup"]["image"] = cli("image", "rm", tag, ok=False).returncode
            except (OSError, subprocess.SubprocessError):
                stamped["cleanup"]["image"] = "failed"
        # Keep config, workload source, and redacted evidence for reproduction.
        (config / "client-evidence.json").write_text(json.dumps(stamped, indent=2) + "\n", encoding="utf-8")
    print(stamped["status"])


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    for name in ("docker", "scratch", "fixture", "kernel"):
        ap.add_argument(f"--{name}", required=True, type=Path)
    for pin_name in ("manifest-sha256", "provenance-sha256"):
        ap.add_argument("--" + pin_name, required=True)
    ap.add_argument("--probe-id", help="private Engine listener nonce for an isolated Machine RPC pipe")
    ap.add_argument("--cli-plugins", type=Path, help="directory of preverified stock Compose and Buildx executables")
    ap.add_argument("--fixed-port", type=int, help="explicitly approved loopback port used for the collision check")
    ap.add_argument("--disposable-engine-confirmed", action="store_true",
                    help="acknowledge workloads/ports/images will be created on the explicit Chrix engine")
    a = ap.parse_args()
    if not a.disposable_engine_confirmed:
        ap.error("explicit confirmation and an authorized disposable engine are required")
    if a.fixed_port is not None and not 1024 <= a.fixed_port <= 65535:
        ap.error("the fixed loopback port must be unprivileged")
    smoke(a)


if __name__ == "__main__":
    main()
