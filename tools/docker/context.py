# SPDX-License-Identifier: GPL-2.0-or-later
"""Plan/register Chrix Docker contexts in a NEW isolated CLI config only."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess

SID = re.compile(r"S-1-[0-9]+(?:-[0-9]+){1,15}\Z")
PIPE = "npipe:////./pipe/"


def plan(sid, desktop, isolated, engine=True):
    if len(sid) > 184 or not SID.fullmatch(sid):
        raise ValueError("expected a Windows user SID")
    endpoints = []
    if engine:
        endpoints.append({"mode": "engine", "contextName": "chrix-engine", "endpoint": PIPE + "chrix-engine-" + sid})
    if isolated:
        endpoints.append({"mode": "isolated", "contextName": "chrix", "endpoint": PIPE + "chrix-docker-" + sid})
    return {"endpoints": endpoints, "use": "chrix-engine" if desktop == "absent" and engine else None,
            "desktopState": desktop, "userConfigChanges": False}


def current_sid():
    output = subprocess.check_output(["whoami.exe", "/user", "/fo", "csv", "/nh"], text=True)
    values = re.findall(r"S-1-[0-9]+(?:-[0-9]+)+", output)
    if len(values) != 1:
        raise ValueError("could not determine the current Windows user SID")
    return values[0]


def fresh(path):
    root = path.resolve(strict=True)
    if not root.is_dir() or any((p.is_symlink() or getattr(p, "is_junction", lambda: False)()) for p in (path.absolute(), *path.absolute().parents)):
        raise ValueError("scratch must be an existing directory with no redirects")
    excluded = [Path.home() / ".docker"]
    for key in ("DOCKER_CONFIG", "HOME", "USERPROFILE"):
        if value := os.environ.get(key):
            excluded.append(Path(value) if key == "DOCKER_CONFIG" else Path(value) / ".docker")
    output = root / "chrix-docker-contexts"
    for user in excluded:
        d = user.resolve()
        if output == d or output.is_relative_to(d) or d.is_relative_to(output):
            raise ValueError("refusing to overlap a user Docker config")
    output.mkdir()  # never mutate an existing CLI config or context
    return output


def api_pair(value):
    if not isinstance(value, str) or not re.fullmatch(r"[0-9]+\.[0-9]+", value):
        raise ValueError("invalid Docker server API version")
    return tuple(map(int, value.split('.')))


def register(docker, config, data):
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("DOCKER_")}
    env["DOCKER_CONFIG"] = str(config)
    prefix = [str(docker), "--config", str(config)]
    # Only explicit Chrix pipes may be probed; never use the Desktop/default
    # endpoint or client policy. Check all modes before writing any metadata.
    for row in data["endpoints"]:
        result = subprocess.run([*prefix, "--host", row["endpoint"], "version", "--format", "{{json .Server}}"],
                                env=env, capture_output=True, text=True, encoding="utf-8", timeout=12)
        if result.returncode:
            raise ValueError(f"{row['contextName']} is not responding to the stock Docker client")
        server = json.loads(result.stdout)
        low, high = (api_pair(server.get(k)) for k in ("MinAPIVersion", "ApiVersion"))
        engine = row["mode"] == "engine"
        valid = (low <= (1, 48) <= high) if engine else low == (1, 44) and high == (1, 48)
        if server.get("Os") != "linux" or server.get("Arch") not in ("amd64", "arm64") or not valid:
            raise ValueError(f"{row['contextName']} has no matching Linux API 1.48 endpoint")
    for row in data["endpoints"]:
        # Stock Docker chooses the on-disk format for the isolated config.
        subprocess.run([*prefix, "context", "create", row["contextName"], "--docker", "host=" + row["endpoint"]],
                       env=env, check=True, timeout=12)
    if data["use"] is not None:
        subprocess.run([*prefix, "context", "use", data["use"]], env=env, check=True, timeout=12)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--sid", help="current user SID; optional on Windows")
    ap.add_argument("--desktop", choices=("present", "absent", "unknown"), default="unknown",
                    help="verified operator observation; unknown preserves the selection")
    ap.add_argument("--isolated", action="store_true", help="include the independently working P4 endpoint")
    ap.add_argument("--without-engine", action="store_true", help="do not register an unavailable Engine mode")
    ap.add_argument("--register-in", type=Path, help="explicit disposable scratch; omitted means JSON plan only")
    ap.add_argument("--docker", type=Path, help="explicit path to stock docker.exe (only with --register-in)")
    a = ap.parse_args()
    sid = a.sid or current_sid()
    p = plan(sid, a.desktop, a.isolated, not a.without_engine)
    if a.register_in:
        if os.name != "nt" or sid != current_sid() or not a.docker or a.docker.name.lower() != "docker.exe" or not p["endpoints"]:
            ap.error("registration needs current Windows SID, actual supported endpoint(s), and explicit docker.exe")
        exe = a.docker.resolve(strict=True)
        config = fresh(a.register_in)
        register(exe, config, p)
        p["isolatedConfig"] = str(config)
    print(json.dumps(p, indent=2))


if __name__ == "__main__":
    main()
