#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Unified real/fake SDK parity acceptance for the three Machine API v1 clients.

One seed, one ordered operation list and one assertion set (scenario.json) are executed by
three drivers — sdk/dotnet (Chrix.Sdk), sdk/python (chrix.py) and sdk/js (chrix.mjs) — against
the same isolated named pipe:

  fake mode (default)  spawns tests/machine-v1/fake_server.py on independent pipes:
                       fake:all  (all capabilities)
                       fake:none (zero capabilities -> capability gating / degradation)
  real mode --pipe N   runs the same drivers/assertions against a live chrixd pipe
                       (NAME='default' resolves chrix-<SID> plus the CHRIX_HOME suffix)

Checks per target:
  * every driver observation matches scenario.json assertions; a skip is only allowed when the
    step's required capability is not declared by the server (fake:all must never skip)
  * the three normalized observations (capabilities + all steps) are identical (parity)
  * cross-SDK shared machine: the python driver owns it, the node and .NET drivers observe the
    same machine (instanceId, seeded file hash, echo stream) and .NET cleans it up
  * cleanup leaves no machine named with this run id; fake logs carry no VIOLATION lines

Exit code 0 = every check passed; 1 = at least one failure. Problems are reported, not hidden:
the drivers never relax assertions and no SDK code is modified.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import secrets
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / "sdk" / "python"))

import chrix  # noqa: E402
from chrix import ChrixError, MachineClient  # noqa: E402

FAKE = ROOT / "tests" / "machine-v1" / "fake_server.py"
OPENRPC = ROOT / "api" / "machine-v1" / "openrpc.json"
DOTNET_DIR = HERE / "dotnet"
DOTNET_PROJECT = DOTNET_DIR / "Chrix.MachineSdk.Driver.csproj"
DOTNET_ARTIFACTS = DOTNET_DIR / "artifacts"
SCENARIO_PATH = HERE / "scenario.json"
SDKS = ("dotnet", "python", "node")

CORE_CAPABILITIES = {
    "execAsync",
    "pty",
    "guestFs",
    "snapshots",
    "guestFetch",
    "execSessions",
    "events",
    "kernelEvents",
    "resourceBudgets",
    "liveFork",
    "arch.arm64",
}


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


def compute_payload(seed):
    n = int(seed["payloadBytes"])
    text = seed["payloadSeed"]
    blocks = []
    for k in range((n + 31) // 32):
        blocks.append(hashlib.sha256(f"{text}:{k}".encode("utf-8")).digest())
    return b"".join(blocks)[:n]


def is_hex32(value):
    return (
        isinstance(value, str)
        and len(value) == 32
        and all(c in "0123456789abcdef" for c in value)
        and value != "0" * 32
    )


# ---------------------------------------------------------------------------
# fake server process
# ---------------------------------------------------------------------------

class FakeServer:
    def __init__(self, capabilities, tag):
        self.pipe = f"chrix-msdk-{tag}-{os.getpid()}-{secrets.token_hex(4)}"
        self._tmp = tempfile.TemporaryDirectory(prefix="chrix-msdk-")
        self.log_path = Path(self._tmp.name) / f"{self.pipe}.log"
        args = [
            sys.executable,
            "-B",
            "-u",
            str(FAKE),
            "--pipe",
            self.pipe,
            "--openrpc",
            str(OPENRPC),
            "--capabilities",
            capabilities,
            "--log",
            str(self.log_path),
        ]
        self.proc = subprocess.Popen(
            args, cwd=str(ROOT), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        )
        self.capabilities = capabilities
        self.violations_list = []
        self._wait_ready()

    def _wait_ready(self):
        deadline = time.monotonic() + 20.0
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                raise RuntimeError(f"fake_server exited early ({self.proc.returncode})")
            try:
                probe = MachineClient.connect(self.pipe, timeout=2.0, connect_timeout=0.25)
            except (ChrixError, OSError):
                time.sleep(0.05)
                continue
            probe.close()
            return
        self.stop()
        raise RuntimeError("fake_server did not start listening within 20s")

    def stop(self):
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=5)
        try:
            text = self.log_path.read_text(encoding="utf-8", errors="replace")
            self.violations_list = [line for line in text.splitlines() if "VIOLATION" in line]
        except OSError:
            self.violations_list = []
        try:
            self._tmp.cleanup()
        except OSError:
            pass


# ---------------------------------------------------------------------------
# drivers
# ---------------------------------------------------------------------------

def build_dotnet():
    cmd = [
        "dotnet",
        "build",
        str(DOTNET_PROJECT),
        "-c",
        "Release",
        "--artifacts-path",
        str(DOTNET_ARTIFACTS),
        "-nologo",
        "-v:q",
    ]
    proc = subprocess.run(
        cmd,
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=600,
    )
    if proc.returncode != 0:
        raise RuntimeError("dotnet build failed:\n" + (proc.stdout[-3000:] + proc.stderr[-3000:]))
    candidates = [
        p for p in DOTNET_ARTIFACTS.rglob("Chrix.MachineSdk.Driver.dll") if "obj" not in p.parts
    ]
    if not candidates:
        raise RuntimeError(f"dotnet build produced no Chrix.MachineSdk.Driver.dll under {DOTNET_ARTIFACTS}")
    candidates.sort(key=lambda p: p.stat().st_mtime, reverse=True)
    return candidates[0]


def find_cached_dotnet_dll():
    if not DOTNET_ARTIFACTS.exists():
        return None
    candidates = [
        p for p in DOTNET_ARTIFACTS.rglob("Chrix.MachineSdk.Driver.dll") if "obj" not in p.parts
    ]
    if not candidates:
        return None
    candidates.sort(key=lambda p: p.stat().st_mtime, reverse=True)
    return candidates[0]


def driver_command(sdk, dotnet_dll, extra):
    if sdk == "python":
        return [sys.executable, "-B", "-u", str(HERE / "driver.py"), *extra]
    if sdk == "node":
        node = os.environ.get("CHRIX_NODE") or os.environ.get("NODE") or "node"
        return [node, str(HERE / "driver.mjs"), *extra]
    return ["dotnet", str(dotnet_dll), *extra]


def run_driver(
    sdk,
    dotnet_dll,
    pipe,
    role,
    label,
    run_id,
    name=None,
    expect_instance=None,
    cleanup=False,
    timeout=240,
):
    extra = [
        "--pipe",
        pipe,
        "--role",
        role,
        "--label",
        label,
        "--run-id",
        run_id,
        "--scenario",
        str(SCENARIO_PATH),
    ]
    if name:
        extra += ["--name", name]
    if expect_instance:
        extra += ["--expect-instance", expect_instance]
    if cleanup:
        extra += ["--cleanup"]
    cmd = driver_command(sdk, dotnet_dll, extra)
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return {"sdk": sdk, "fatal": f"driver timed out after {timeout}s"}
    except OSError as exc:
        return {"sdk": sdk, "fatal": f"cannot start driver: {exc}"}
    parsed = None
    for line in reversed([line for line in proc.stdout.splitlines() if line.strip()]):
        try:
            parsed = json.loads(line)
            break
        except json.JSONDecodeError:
            continue
    if parsed is None:
        return {
            "sdk": sdk,
            "fatal": f"driver produced no JSON (exit {proc.returncode})",
            "_stderr_tail": proc.stderr[-1500:],
        }
    if proc.returncode != 0 and "fatal" not in parsed:
        parsed["fatal"] = f"driver exited {proc.returncode}"
    if proc.stderr.strip():
        parsed["_stderr_tail"] = proc.stderr[-1000:]
    return parsed


# ---------------------------------------------------------------------------
# assertions and parity
# ---------------------------------------------------------------------------

def first_diff(a, b, path="$"):
    if type(a) is not type(b):
        return f"{path}: type {type(a).__name__} != {type(b).__name__} ({a!r} vs {b!r})"
    if isinstance(a, dict):
        for key in sorted(set(a) | set(b)):
            if key not in a:
                return f"{path}.{key}: missing on left"
            if key not in b:
                return f"{path}.{key}: missing on right"
            diff = first_diff(a[key], b[key], f"{path}.{key}")
            if diff:
                return diff
        return None
    if isinstance(a, list):
        if len(a) != len(b):
            return f"{path}: length {len(a)} != {len(b)}"
        for index, (x, y) in enumerate(zip(a, b)):
            diff = first_diff(x, y, f"{path}[{index}]")
            if diff:
                return diff
        return None
    if a != b:
        return f"{path}: {a!r} != {b!r}"
    return None


def validate_full(obs, target_kind, scenario):
    errors = []
    if obs.get("role") != "full":
        errors.append(f"role {obs.get('role')!r}")
    caps = obs.get("capabilities")
    if not isinstance(caps, list) or any(not isinstance(c, str) for c in caps):
        errors.append("capabilities must be a list of strings")
        caps = []
    if caps != sorted(caps):
        errors.append("capabilities must be sorted")
    capset = set(caps)
    steps = obs.get("steps")
    if not isinstance(steps, dict):
        errors.append("steps must be an object")
        return errors
    assertions = scenario["assertions"]

    for step in scenario["steps"]:
        sid = step["id"]
        requires = step.get("requires")
        entry = steps.get(sid)
        if not isinstance(entry, dict):
            errors.append(f"{sid}: missing observation")
            continue
        status = entry.get("status")
        if status == "error":
            errors.append(f"{sid}: driver recorded error: {entry.get('error')}")
            continue
        if status == "skip":
            if requires is None:
                errors.append(f"{sid}: skipped without a capability requirement")
            elif requires in capset:
                errors.append(f"{sid}: skipped although capability '{requires}' is declared")
            elif target_kind == "fake_all":
                errors.append(f"{sid}: fake:all must not skip (missing {requires})")
            continue
        if status != "ok":
            errors.append(f"{sid}: unexpected status {status!r}")
            continue
        if requires is not None and requires not in capset:
            errors.append(f"{sid}: ran although capability '{requires}' is not declared")
            continue
        for field, expected in assertions.get(sid, {}).items():
            actual = entry.get(field, "<missing>")
            if actual != expected:
                errors.append(f"{sid}.{field}: expected {expected!r}, got {actual!r}")

    gates_step = steps.get("capability_gates")
    if isinstance(gates_step, dict) and gates_step.get("status") == "ok":
        gates_obs = gates_step.get("gates")
        if not isinstance(gates_obs, dict):
            errors.append("capability_gates: missing gates map")
        else:
            expected_code = scenario["gateExpectation"]["missingErrorCode"]
            for gate in scenario["gates"]:
                gid = gate["id"]
                observed = gates_obs.get(gid)
                if not isinstance(observed, dict):
                    errors.append(f"gate {gid}: missing")
                    continue
                declared = gate["requires"] in capset
                if observed.get("declared") is not declared:
                    errors.append(
                        f"gate {gid}: declared={observed.get('declared')!r} but capability "
                        f"'{gate['requires']}' in caps = {declared}"
                    )
                if declared:
                    if "errorCode" in observed:
                        errors.append(f"gate {gid}: declared gate must not probe (errorCode {observed.get('errorCode')!r})")
                elif observed.get("errorCode") != expected_code:
                    errors.append(f"gate {gid}: expected errorCode {expected_code}, got {observed.get('errorCode')!r}")

    handshake = steps.get("handshake")
    if isinstance(handshake, dict) and handshake.get("status") == "ok":
        if handshake.get("capabilities") != caps:
            errors.append("handshake.capabilities differs from top-level capabilities")
        if target_kind == "fake_none" and caps:
            errors.append(f"fake:none must declare no capabilities, got {caps}")
        if target_kind == "fake_all":
            if len(caps) < 20:
                errors.append(f"fake:all must declare the full capability set, got {len(caps)}")
            missing = sorted(CORE_CAPABILITIES - capset)
            if missing:
                errors.append(f"fake:all missing core capabilities {missing}")
    return errors


def compare_parity(obs_by_sdk):
    errors = []
    labels = list(obs_by_sdk)
    base_sdk = labels[0]
    base = obs_by_sdk[base_sdk]
    for sdk in labels[1:]:
        other = obs_by_sdk[sdk]
        if base.get("capabilities") != other.get("capabilities"):
            errors.append(f"capabilities {base_sdk} != {sdk}")
        diff = first_diff(base.get("steps"), other.get("steps"), f"steps.{sdk}")
        if diff:
            errors.append(f"{base_sdk} vs {sdk}: {diff}")
    return errors


# ---------------------------------------------------------------------------
# shared-machine cross-SDK phase
# ---------------------------------------------------------------------------

def list_machine_names(pipe):
    client = MachineClient.connect(pipe, timeout=10.0, connect_timeout=5.0)
    try:
        listed = client.call("machine.list", {}, timeout=10.0)
        machines = listed.get("machines") if isinstance(listed, dict) else []
        return [m.get("name") for m in machines if isinstance(m, dict)]
    finally:
        try:
            client.close()
        except Exception:
            pass


def best_effort_cleanup(pipe, name):
    try:
        client = MachineClient.connect(pipe, timeout=10.0, connect_timeout=5.0)
    except Exception:
        return
    try:
        try:
            client.call("machine.stop", {"name": name}, timeout=10.0)
        except ChrixError:
            pass
        try:
            client.call("machine.delete", {"name": name}, timeout=10.0)
        except ChrixError:
            pass
    finally:
        try:
            client.close()
        except Exception:
            pass


def validate_observer(obs, has_fs, expected_echo, expected_sha, expect_cleanup):
    if "fatal" in obs:
        return [f"{obs.get('fatal')} {obs.get('_stderr_tail', '')}".strip()]
    errors = []
    if obs.get("role") != "observer":
        errors.append(f"role {obs.get('role')!r}")
    if obs.get("state") != "running":
        errors.append(f"state {obs.get('state')!r}")
    if obs.get("instanceIdMatch") is not True:
        errors.append(f"instanceIdMatch {obs.get('instanceIdMatch')!r}")
    if obs.get("listed") is not True:
        errors.append("listed")
    if obs.get("echoText") != expected_echo:
        errors.append(f"echoText {obs.get('echoText')!r}")
    if has_fs:
        if obs.get("fsStatus") != "ok":
            errors.append(f"fsStatus {obs.get('fsStatus')!r}")
        if obs.get("fsShaMatches") is not True:
            errors.append("fsShaMatches")
        if obs.get("fsSha256") != expected_sha:
            errors.append("fsSha256")
    elif obs.get("fsStatus") != "skip":
        errors.append(f"fsStatus {obs.get('fsStatus')!r} (guestFs not declared)")
    cleanup = obs.get("cleanup")
    if expect_cleanup:
        if not isinstance(cleanup, dict):
            errors.append("cleanup block missing")
        else:
            if cleanup.get("stopState") != "stopped":
                errors.append(f"cleanup.stopState {cleanup.get('stopState')!r}")
            if cleanup.get("deleted") is not True:
                errors.append("cleanup.deleted")
            if cleanup.get("getAfterDeleteCode") != -32004:
                errors.append(f"cleanup.getAfterDeleteCode {cleanup.get('getAfterDeleteCode')!r}")
            if cleanup.get("listedAfterDelete") is not False:
                errors.append(f"cleanup.listedAfterDelete {cleanup.get('listedAfterDelete')!r}")
    elif cleanup is not None:
        errors.append("unexpected cleanup block")
    return errors


def run_shared_phase(target_label, pipe, run_id, scenario, dotnet_dll, report):
    seed = scenario["seed"]
    shared = f"{seed['machinePrefix']}-shared-{run_id}"
    expected_echo = seed["echoText"] + "\n"
    expected_sha = seed["payloadSha256"]

    owner = run_driver("python", dotnet_dll, pipe, "owner", "python", run_id, name=shared)
    if "fatal" in owner:
        report(
            target_label,
            "shared/owner",
            "fail",
            f"{owner.get('fatal')} {owner.get('_stderr_tail', '')}".strip(),
        )
        best_effort_cleanup(pipe, shared)
        return
    caps = owner.get("capabilities") if isinstance(owner.get("capabilities"), list) else []
    has_fs = "guestFs" in caps
    errors = []
    if owner.get("state") != "running":
        errors.append(f"owner state {owner.get('state')!r}")
    if not is_hex32(owner.get("instanceId")):
        errors.append("owner instanceId shape")
    if owner.get("echoText") != expected_echo:
        errors.append(f"owner echoText {owner.get('echoText')!r}")
    if owner.get("fsWritten") is not has_fs:
        errors.append(f"owner fsWritten {owner.get('fsWritten')!r} (guestFs={has_fs})")
    if has_fs and owner.get("payloadSha256") != expected_sha:
        errors.append("owner payloadSha256")
    report(target_label, "shared/owner", "fail" if errors else "pass", "; ".join(errors))

    instance = owner.get("instanceId")
    node = run_driver(
        "node", dotnet_dll, pipe, "observer", "node", run_id, name=shared, expect_instance=instance
    )
    node_errors = validate_observer(node, has_fs, expected_echo, expected_sha, expect_cleanup=False)
    report(target_label, "shared/observer-node", "fail" if node_errors else "pass", "; ".join(node_errors))

    net = run_driver(
        "dotnet",
        dotnet_dll,
        pipe,
        "observer",
        "dotnet",
        run_id,
        name=shared,
        expect_instance=instance,
        cleanup=True,
    )
    net_errors = validate_observer(net, has_fs, expected_echo, expected_sha, expect_cleanup=True)
    report(target_label, "shared/observer-dotnet", "fail" if net_errors else "pass", "; ".join(net_errors))

    if errors or node_errors or net_errors:
        best_effort_cleanup(pipe, shared)


# ---------------------------------------------------------------------------
# target execution
# ---------------------------------------------------------------------------

def run_target(target_label, target_kind, pipe, run_id, scenario, dotnet_dll, report):
    full_obs = {}
    for sdk in SDKS:
        obs = run_driver(sdk, dotnet_dll, pipe, "full", sdk, run_id)
        label = f"full/{sdk}"
        if "fatal" in obs:
            detail = f"{obs.get('fatal')} {obs.get('_stderr_tail', '')}".strip()
            report(target_label, label, "fail", detail)
            full_obs[sdk] = None
            continue
        errors = validate_full(obs, target_kind, scenario)
        report(target_label, label, "fail" if errors else "pass", "; ".join(errors[:6]))
        full_obs[sdk] = obs

    if all(full_obs.get(sdk) is not None for sdk in SDKS):
        parity_errors = compare_parity(full_obs)
        report(target_label, "parity/full", "fail" if parity_errors else "pass", "; ".join(parity_errors[:6]))
    else:
        report(target_label, "parity/full", "fail", "missing full observations")

    try:
        names = list_machine_names(pipe)
        residue = [n for n in names if isinstance(n, str) and run_id in n]
        report(
            target_label,
            "residue/full",
            "fail" if residue else "pass",
            f"leftover machines: {residue}" if residue else "",
        )
    except Exception as exc:  # noqa: BLE001 - reported as a check failure
        report(target_label, "residue/full", "fail", f"machine.list failed: {exc}")

    run_shared_phase(target_label, pipe, run_id, scenario, dotnet_dll, report)

    try:
        names = list_machine_names(pipe)
        residue = [n for n in names if isinstance(n, str) and run_id in n]
        report(
            target_label,
            "residue/shared",
            "fail" if residue else "pass",
            f"leftover machines: {residue}" if residue else "",
        )
    except Exception as exc:  # noqa: BLE001 - reported as a check failure
        report(target_label, "residue/shared", "fail", f"machine.list failed: {exc}")


def main(argv=None):
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument(
        "--pipe",
        default=None,
        help="real chrixd pipe name ('default' resolves chrix-<SID> + CHRIX_HOME suffix); omit for fake mode",
    )
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--no-build", action="store_true", help="reuse the last dotnet driver build")
    args = parser.parse_args(argv)

    scenario = json.loads(SCENARIO_PATH.read_text(encoding="utf-8"))
    seed = scenario["seed"]
    computed = sha256_hex(compute_payload(seed))
    if computed != seed["payloadSha256"]:
        print(f"scenario seed payloadSha256 drift: computed {computed}", file=sys.stderr)
        return 2
    if scenario["assertions"]["exec_echo_stream"]["stdoutText"] != seed["echoText"] + "\n":
        print("scenario assertion echoText drift", file=sys.stderr)
        return 2

    results = []

    def report(target, name, status, detail=""):
        results.append({"target": target, "name": name, "status": status, "detail": detail})
        if not args.json:
            line = f"[{status.upper():4}] {target} :: {name}"
            if detail:
                line += " — " + detail.splitlines()[0][:400]
            print(line, flush=True)

    run_id = secrets.token_hex(3)
    dotnet_dll = None
    build_error = None
    if args.no_build:
        dotnet_dll = find_cached_dotnet_dll()
        if dotnet_dll is None:
            build_error = "no cached dotnet driver build; run without --no-build"
    else:
        try:
            dotnet_dll = build_dotnet()
        except Exception as exc:  # noqa: BLE001 - reported as a setup failure
            build_error = str(exc)
    if dotnet_dll is None:
        report("setup", "dotnet-build", "fail", build_error or "dotnet build failed")
        if args.json:
            print(json.dumps({"passed": 0, "failed": 1, "results": results}, ensure_ascii=False, indent=2))
        return 1

    if args.pipe:
        pipe = chrix.resolve_pipe_name(None) if args.pipe == "default" else args.pipe
        run_target(f"real:{pipe}", "real", pipe, run_id, scenario, dotnet_dll, report)
    else:
        for tag, capabilities, kind in (("all", "all", "fake_all"), ("none", "none", "fake_none")):
            target = f"fake:{tag}"
            fake = None
            try:
                fake = FakeServer(capabilities, tag)
            except Exception as exc:  # noqa: BLE001 - reported as a setup failure
                report(target, "fake-start", "fail", str(exc))
                continue
            try:
                run_target(target, kind, fake.pipe, run_id, scenario, dotnet_dll, report)
            finally:
                fake.stop()
                violations = fake.violations_list
                report(
                    target,
                    "fake-log",
                    "fail" if violations else "pass",
                    "; ".join(violations[:3]),
                )

    passed = sum(1 for r in results if r["status"] == "pass")
    failed = sum(1 for r in results if r["status"] == "fail")
    if args.json:
        print(
            json.dumps(
                {
                    "mode": "real" if args.pipe else "fake",
                    "passed": passed,
                    "failed": failed,
                    "results": results,
                },
                ensure_ascii=False,
                indent=2,
            )
        )
    else:
        print(f"\n{passed} passed, {failed} failed ({'real' if args.pipe else 'fake'} mode)")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
