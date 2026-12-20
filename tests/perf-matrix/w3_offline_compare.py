#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""W3/M4 offline-AOT on/off paired comparison on the frozen npm install metric.

M4 compares two arms of the same engine build on one host, one frozen workload
and the same warm jitcache:

  off  offline AOT disabled: the runtime carries a ``--dynjit-only``
       ``chrix-aot.dll`` (0 offline ELF pages; online DynJIT + jitcache only)
  on   offline AOT enabled: the runtime carries a ``hybrid-aot-dynjit``
       ``chrix-aot.dll`` (offline ELF pages + online DynJIT)

This module never re-implements boot or the npm workload.  It drives the
existing runner ``tests/software/native-ubuntu.py --locked --execution-stats``
(one subprocess per run) and consumes the existing npm metric
``installHostSeconds`` plus the W0 execution telemetry
(``tests/perf-matrix/telemetry.py``) from the runner's ``report.json``.

Same-cache warmup (同缓存预热):
  * every run shares one ``CHRIX_JITCACHE_DIR`` (``--cache-dir``, default
    ``<out>/jitcache``); inherited ``CHRIX_*`` flags are stripped and
    ``CHRIX_JITCACHE_VCPUS=<cpus>`` is set explicitly so both arms resolve the
    same vCPU domain;
  * ``--warmups`` (default 1) unmeasured runs per arm fill each arm's cache
    blob in that shared directory before the measured pairs start;
  * every measured run must show the broker ``[jitcache] ... prepare=hit_cache``
    line in its boot.log and a cache blob named after its arm tag.

Paired median + configurable allowed-gap gate:
  * pairs alternate order (off->on, on->off, ...); the per-pair ratio is
    ``off_ms / on_ms`` and the paired median is ``median(ratios)`` (bootstrap
    seed/resamples follow ``tests/perf-matrix/pair_stats.py``);
  * ``--allowed-gap`` (default 0.05) gates ``median(off/on) - 1 <= gap``;
  * any invalid pair is retained verbatim and makes the statistics ineligible.

Result identity and layered data:
  * result identity: every run must pass the same locked-npm markers
    (``--locked``) and share one identity digest (workload cpio, assets
    manifest, device shim, kernel, cpus, ram, requested markers); boot.log
    hashes are excluded because they differ per run;
  * arm identity: the off sidecar must be ``dynjit-only`` with 0 pages / 0
    functions / 0 entries, the on sidecar ``hybrid-aot-dynjit`` with
    pages/functions/entries > 0, each sidecar ``dllSha256`` must match the
    actual DLL, and both arms must share the same worker/shim/kernel bytes and
    differ only in the AOT DLL identity;
  * layered data (``instructionCounts``): the off arm must show ``block=0``,
    ``il=0`` and ``aot == dynjit`` (offline AOT layer 0); the on arm must show
    ``aot - dynjit > 0`` (the offline AOT layer actually executed); layer sums
    follow ``telemetry.py``.

Exit codes: 0 = gate passed, 1 = gate failed, 2 = rejected input/missing data.
``--analyze <out>`` re-judges a saved ``runs.json`` (for example with another
``--allowed-gap``) without running any load.

Usage (two prepared worker runtimes):

    python -B -u tests/perf-matrix/w3_offline_compare.py \\
      --off-runtime .work/core-m1/m4/off/worker \\
      --on-runtime .work/core-m1/m4/on/worker \\
      --cli .work/core-m1/agent-rt/chrix.exe \\
      --assets .work/core-m1/workbench \\
      --asset-pin 33305eeb97460d41fb5d7c0d477335a200d1797149bec657796b931798e2b2dc \\
      --cpus 1 --pairs 3 --warmups 1 --allowed-gap 0.05 \\
      --out .work/core-m1/m4/compare

Usage (one base runtime plus the two AOT DLL builds; both arms are staged
under ``<out>/stage/{off,on}`` and differ only in ``chrix-aot.dll``):

    python -B -u tests/perf-matrix/w3_offline_compare.py \\
      --base-runtime .work/core-m1/agent-rt/worker \\
      --off-dll .work/core-m1/m4/off/chrix-aot.dll \\
      --on-dll .work/core-m1/m4/on/chrix-aot.dll \\
      --cli .work/core-m1/agent-rt/chrix.exe --assets .work/core-m1/workbench \\
      --out .work/core-m1/m4/compare

Re-judge saved evidence with another gap (no load):

    python -B -u tests/perf-matrix/w3_offline_compare.py --analyze .work/core-m1/m4/compare --allowed-gap 0.03
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import random
import re
import shutil
import statistics
import subprocess
import sys
import time
from collections import OrderedDict
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
from pair_stats import BOOTSTRAP_RESAMPLES, BOOTSTRAP_SEED  # noqa: E402
from telemetry import validate_telemetry  # noqa: E402

RUNNER = ROOT / "tests" / "software" / "native-ubuntu.py"
KIND = "w3-offline-aot-compare"
SCHEMA = 1
ARMS = ("off", "on")
NPM_METRIC = "installHostSeconds"
LOCKED_MARKERS = [
    "LOCKED-NPM-BEGIN",
    "LOCKED-NPM-END",
    "CHRIX-REGISTRY-SMOKE=42",
    "LOCKED-NATIVE-SOFTWARE-PASS",
    "CHRIX-AMD64-JOB-EXIT=37",
]
INSTRUCTION_LAYERS = ("total", "aot", "dynjit", "block", "il", "one")
EXIT_REASONS = ("smc", "markcode", "fallback", "fault", "syscall", "budget")
AOT_DLL_NAME = "chrix-aot.dll"
AOT_SIDECAR_NAME = "chrix-aot.json"
# Runtime files that must be byte-identical between the two arms: the toggle
# may only change the offline AOT DLL (+ sidecar), never the engine build.
ENGINE_REQUIRED = (
    "worker/Chrix.Worker.dll",
    "worker/chrix-device-shim.dll",
    "x64/chrix-kernel.dll",
)
ENGINE_OPTIONAL = (
    "worker/Chrix.Worker.exe",
    "worker/Chrix.Worker.deps.json",
    "worker/Chrix.Worker.runtimeconfig.json",
)
IDENTITY_EXCLUDED_SHA = ("boot.log",)
IDENTITY_SHA_REQUIRED = ("manifest.json", "chrix-device-shim.dll", "chrix-kernel.dll")
DEFAULT_PAIRS = 3
DEFAULT_WARMUPS = 1
DEFAULT_MIN_PAIRS = 1
DEFAULT_ALLOWED_GAP = 0.05
DEFAULT_CPUS = 1
DEFAULT_SECONDS = 700
EPS = 1e-12
_CI_LOW_RANK = 250
_CI_HIGH_RANK = 9750


class Rejected(ValueError):
    """Input that cannot be judged at all (exit code 2)."""


def _is_count(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _finite_positive(value) -> bool:
    return (isinstance(value, (int, float)) and not isinstance(value, bool)
            and math.isfinite(value) and value > 0)


def _is_hex64(value) -> bool:
    return isinstance(value, str) and re.fullmatch(r"[0-9a-fA-F]{64}", value) is not None


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    with Path(path).open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def read_json(path: Path):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def save_json(path: Path, payload) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, allow_nan=False) + "\n", encoding="utf-8")


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# --------------------------------------------------------------------------
# Driving the existing runner (tests/software/native-ubuntu.py)
# --------------------------------------------------------------------------

def build_runner_command(runner, cli, runtime, assets, asset_pin, cpus, seconds, out_dir,
                         mode: str = "jit") -> list[str]:
    """Build the exact argv of the existing locked-npm runner for one run."""
    cmd = [
        sys.executable, "-B", "-u", str(runner),
        "--cli", str(cli),
        "--runtime", str(runtime),
        "--assets", str(assets),
    ]
    if asset_pin:
        cmd += ["--asset-pin", str(asset_pin)]
    cmd += [
        "--mode", str(mode),
        "--locked",
        "--execution-stats",
        "--cpus", str(int(cpus)),
        "--seconds", str(int(seconds)),
        "--out", str(out_dir),
    ]
    return cmd


def build_runner_env(base_env, cache_dir, cpus) -> dict:
    """Environment for the runner: shared jitcache, no inherited CHRIX_* flags.

    The runner adds CHRIX_HOME/CHRIX_RUNTIME itself; stripping every inherited
    CHRIX_* variable keeps CHRIX_NO_JITCACHE / CHRIX_NO_DYNJIT / CHRIX_DEV_CMDLINE
    from silently changing one arm.
    """
    source = os.environ if base_env is None else base_env
    env = {key: value for key, value in source.items()
           if not key.upper().startswith("CHRIX_")}
    env["CHRIX_JITCACHE_DIR"] = str(cache_dir)
    env["CHRIX_JITCACHE_VCPUS"] = str(int(cpus))
    return env


def plan_runs(pairs: int, warmups: int) -> list[dict]:
    """Planned run order: warmups first (one per arm), then alternating pairs."""
    plan = []
    for index in range(warmups):
        order = ("off", "on") if index % 2 == 0 else ("on", "off")
        for position, arm in enumerate(order):
            plan.append({
                "phase": "warmup", "index": index + 1, "pair": None,
                "position": position, "order": list(order), "arm": arm,
                "name": f"warmup{index + 1:02d}-{arm}",
            })
    for pair in range(1, pairs + 1):
        order = ("off", "on") if pair % 2 == 1 else ("on", "off")
        for position, arm in enumerate(order):
            plan.append({
                "phase": "pair", "index": pair, "pair": pair,
                "position": position, "order": list(order), "arm": arm,
                "name": f"pair{pair:02d}-{arm}",
            })
    return plan


# --------------------------------------------------------------------------
# Runtime / arm identity
# --------------------------------------------------------------------------

def runtime_files(runtime: Path) -> dict:
    runtime = Path(runtime)
    root = runtime.parent
    paths = {
        "worker/Chrix.Worker.dll": runtime / "Chrix.Worker.dll",
        "worker/Chrix.Worker.exe": runtime / "Chrix.Worker.exe",
        "worker/Chrix.Worker.deps.json": runtime / "Chrix.Worker.deps.json",
        "worker/Chrix.Worker.runtimeconfig.json": runtime / "Chrix.Worker.runtimeconfig.json",
        "worker/chrix-device-shim.dll": runtime / "chrix-device-shim.dll",
        "worker/chrix-aot.dll": runtime / AOT_DLL_NAME,
        "worker/chrix-aot.json": runtime / AOT_SIDECAR_NAME,
        "x64/chrix-kernel.dll": root / "x64" / "chrix-kernel.dll",
        "x64/chrix-aot.dll": root / "x64" / AOT_DLL_NAME,
        "x64/chrix-aot.json": root / "x64" / AOT_SIDECAR_NAME,
    }
    out = {}
    for key, path in paths.items():
        exists = path.is_file()
        out[key] = {
            "path": str(path),
            "exists": exists,
            "sha256": sha256_file(path) if exists else None,
            "bytes": path.stat().st_size if exists else None,
        }
    return out


def classify_offline_aot(sidecar) -> str:
    """Return ``off`` (dynjit-only, 0 offline pages), ``on`` (hybrid) or ``unknown``."""
    if not isinstance(sidecar, dict):
        return "unknown"
    mode = sidecar.get("mode")
    pages = sidecar.get("pages")
    functions = sidecar.get("functions")
    entries = sidecar.get("entries")
    if not all(isinstance(value, int) and not isinstance(value, bool)
               for value in (pages, functions, entries)):
        return "unknown"
    if mode == "dynjit-only" and pages == 0 and functions == 0 and entries == 0:
        return "off"
    if mode == "hybrid-aot-dynjit" and pages > 0 and functions > 0 and entries > 0:
        return "on"
    return "unknown"


def runtime_identity(runtime) -> dict:
    """Identity of one arm runtime directory (worker dir passed as --runtime)."""
    runtime = Path(runtime)
    files = runtime_files(runtime)
    sidecar_path = runtime / AOT_SIDECAR_NAME
    sidecar = read_json(sidecar_path) if sidecar_path.is_file() else None
    sidecar_error = None
    if sidecar_path.is_file() and not isinstance(sidecar, dict):
        sidecar_error = "aot_sidecar_bad_json"
    aot = {}
    if isinstance(sidecar, dict):
        for key in ("mode", "pages", "functions", "entries", "buildId", "dllSha256",
                    "dllBytes", "ruleAbi", "compilerVersion", "incdecJcc", "aluJcc",
                    "singlePage", "ruleStats"):
            if key in sidecar:
                aot[key] = sidecar[key]
    reasons = []
    if not files["worker/chrix-aot.dll"]["exists"]:
        reasons.append("aot_dll_missing")
    if not files["worker/chrix-aot.json"]["exists"]:
        reasons.append("aot_sidecar_missing")
    if sidecar_error:
        reasons.append(sidecar_error)
    for key in ENGINE_REQUIRED:
        if not files[key]["exists"]:
            reasons.append("engine_file_missing:" + key)
    if isinstance(sidecar, dict):
        dll = files["worker/chrix-aot.dll"]
        if sidecar.get("dllSha256") != dll["sha256"]:
            reasons.append("aot_dll_sha_mismatch")
        if "dllBytes" in sidecar and sidecar.get("dllBytes") != dll["bytes"]:
            reasons.append("aot_dll_bytes_mismatch")
        x64 = files["x64/chrix-aot.dll"]
        if x64["exists"] and x64["sha256"] != dll["sha256"]:
            reasons.append("aot_dll_x64_copy_mismatch")
    return {
        "runtime": str(runtime),
        "root": str(runtime.parent),
        "files": files,
        "aot": aot,
        "sidecar": str(sidecar_path),
        "sidecarError": sidecar_error,
        "offlineAot": classify_offline_aot(sidecar),
        "valid": not reasons,
        "reasons": reasons,
    }


def arm_checks(arms: dict) -> "OrderedDict[str, dict]":
    """Check the two arm identities: off / on semantics and shared engine bytes."""
    checks: OrderedDict[str, dict] = OrderedDict()
    off = arms.get("off") or {}
    on = arms.get("on") or {}
    off_reasons = list(off.get("reasons") or [])
    if off.get("offlineAot") != "off":
        off_reasons.append("offline_aot_not_off:" + str(off.get("offlineAot")))
    checks["arms.off"] = {"ok": not off_reasons, "reasons": off_reasons,
                          "offlineAot": off.get("offlineAot"), "aot": off.get("aot")}
    on_reasons = list(on.get("reasons") or [])
    if on.get("offlineAot") != "on":
        on_reasons.append("offline_aot_not_on:" + str(on.get("offlineAot")))
    checks["arms.on"] = {"ok": not on_reasons, "reasons": on_reasons,
                         "offlineAot": on.get("offlineAot"), "aot": on.get("aot")}
    shared = []
    off_files = off.get("files") or {}
    on_files = on.get("files") or {}
    for key in ENGINE_REQUIRED:
        left = off_files.get(key) or {}
        right = on_files.get(key) or {}
        if not left.get("exists") or not right.get("exists"):
            shared.append("engine_missing:" + key)
        elif left.get("sha256") != right.get("sha256"):
            shared.append("engine_differs:" + key)
    for key in ENGINE_OPTIONAL:
        left = off_files.get(key) or {}
        right = on_files.get(key) or {}
        if left.get("exists") and right.get("exists") and left.get("sha256") != right.get("sha256"):
            shared.append("engine_differs:" + key)
    off_dll = off_files.get("worker/chrix-aot.dll") or {}
    on_dll = on_files.get("worker/chrix-aot.dll") or {}
    if not off_dll.get("exists") or not on_dll.get("exists"):
        shared.append("aot_dll_missing")
    elif off_dll.get("sha256") == on_dll.get("sha256"):
        shared.append("aot_dll_identical")
    off_build = (off.get("aot") or {}).get("buildId")
    on_build = (on.get("aot") or {}).get("buildId")
    if off_build and on_build and off_build == on_build:
        shared.append("aot_build_id_identical")
    checks["arms.shared_engine"] = {"ok": not shared, "reasons": shared}
    return checks


# --------------------------------------------------------------------------
# Report validity, result identity, layered data
# --------------------------------------------------------------------------

def validate_report(report, cpus: int) -> list[str]:
    """Report-level validity of one runner report (never invents missing data)."""
    if not isinstance(report, dict):
        return ["report_not_object"]
    reasons = []
    if report.get("passed") is not True:
        reasons.append("report_not_passed")
    if report.get("workerExit") != 0:
        reasons.append("worker_exit_nonzero")
    if report.get("cpus") != cpus:
        reasons.append("report_cpus_mismatch")
    devices = report.get("devices")
    if not isinstance(devices, dict):
        reasons.append("devices_missing")
    else:
        if devices.get("rc") != 0:
            reasons.append("devices_rc_nonzero")
        if devices.get("machine") != 62:
            reasons.append("devices_machine_not_amd64")
        if devices.get("mode") != "jit":
            reasons.append("devices_mode_not_jit")
        if devices.get("cpus") != cpus:
            reasons.append("devices_cpus_mismatch")
        if devices.get("hostMath") is not True:
            reasons.append("devices_hostmath_missing")
        if not _is_count(devices.get("mathSteps")) or devices.get("mathSteps", 0) <= 0:
            reasons.append("devices_math_steps_missing")
        if devices.get("aot") is not True:
            reasons.append("devices_aot_missing")
        if not _is_count(devices.get("aotSteps")) or devices.get("aotSteps", 0) <= 0:
            reasons.append("devices_aot_steps_missing")
    errors = report.get("telemetryErrors")
    if errors:
        reasons.append("telemetry_errors:" + ",".join(str(item) for item in errors))
    if not _finite_positive(report.get(NPM_METRIC)):
        reasons.append("npm_metric_missing")
    if report.get("requested") != LOCKED_MARKERS:
        reasons.append("locked_markers_mismatch")
    telemetry = report.get("telemetry")
    if not isinstance(telemetry, dict):
        reasons.append("telemetry_missing")
    else:
        for item in validate_telemetry(telemetry):
            reasons.append("telemetry_" + str(item))
        if not isinstance(telemetry.get("execution"), dict):
            reasons.append("telemetry_execution_missing")
    sha = report.get("sha256")
    if not isinstance(sha, dict):
        reasons.append("sha256_missing")
    else:
        for key in IDENTITY_SHA_REQUIRED:
            if not _is_hex64(sha.get(key)):
                reasons.append("sha256_missing:" + key)
        workload_keys = [key for key in sha
                         if key not in IDENTITY_EXCLUDED_SHA and key not in IDENTITY_SHA_REQUIRED]
        if not workload_keys:
            reasons.append("sha256_workload_missing")
    return reasons


def result_identity(report) -> tuple[dict | None, str | None]:
    """Stable result identity of one run (boot.log hash and timings excluded)."""
    if not isinstance(report, dict):
        return None, None
    devices = report.get("devices") if isinstance(report.get("devices"), dict) else {}
    sha = report.get("sha256") if isinstance(report.get("sha256"), dict) else {}
    identity = {
        "passed": report.get("passed"),
        "workerExit": report.get("workerExit"),
        "cpus": report.get("cpus"),
        "ramMiB": report.get("ramMiB"),
        "bundleSha256": report.get("bundleSha256"),
        "requested": report.get("requested"),
        "devices": {key: devices.get(key) for key in ("rc", "machine", "mode", "cpus", "hostMath")},
        "sha256": {key: value for key, value in sorted(sha.items())
                   if key not in IDENTITY_EXCLUDED_SHA},
    }
    digest = sha256_bytes(json.dumps(identity, sort_keys=True, separators=(",", ":")).encode("utf-8"))
    return identity, digest


def layer_data(report) -> dict:
    """Layered execution evidence of one report (instructionCounts + exit reasons)."""
    telemetry = report.get("telemetry") if isinstance(report, dict) else None
    execution = telemetry.get("execution") if isinstance(telemetry, dict) else None
    execution = execution if isinstance(execution, dict) else {}
    counts = execution.get("instructionCounts")
    counts = counts if isinstance(counts, dict) else {}
    x64 = telemetry.get("x64Stats") if isinstance(telemetry, dict) else None
    x64 = x64 if isinstance(x64, dict) else {}
    layers = {key: counts.get(key) for key in INSTRUCTION_LAYERS}
    offline = None
    if all(_is_count(layers[key]) for key in INSTRUCTION_LAYERS):
        offline = layers["aot"] - layers["dynjit"]
    exits = execution.get("exitReasonCounts")
    exits = exits if isinstance(exits, dict) else {}
    return {
        "instructionCounts": layers,
        "offlineAot": offline,
        "exitReasonCounts": {key: exits.get(key) for key in EXIT_REASONS},
        "aotSyncContext": execution.get("aotSyncContext"),
        "managedReturns": execution.get("managedReturns"),
        "aotEntries": x64.get("aotEntries"),
        "dynComp": x64.get("dynComp"),
        "dynKB": x64.get("dynKB"),
        "dynFlush": x64.get("dynFlush"),
    }


def layer_reasons(layers, arm: str) -> list[str]:
    """Arm-specific layered-data checks (off: no offline AOT layer, on: layer used)."""
    counts = (layers or {}).get("instructionCounts")
    if not isinstance(counts, dict) or not all(_is_count(counts.get(key)) for key in INSTRUCTION_LAYERS):
        return ["instruction_layers_missing"]
    reasons = []
    if counts["total"] <= 0:
        reasons.append("layer_total_zero")
    if counts["aot"] + counts["block"] + counts["one"] != counts["total"]:
        reasons.append("layer_sum_mismatch")
    if counts["il"] > counts["block"]:
        reasons.append("layer_il_exceeds_block")
    if counts["dynjit"] > counts["aot"]:
        reasons.append("layer_dynjit_exceeds_aot")
    if counts["aot"] <= 0:
        reasons.append("layer_aot_zero")
    offline = counts["aot"] - counts["dynjit"]
    if arm == "off":
        if counts["block"] != 0:
            reasons.append("off_layer_block_nonzero")
        if counts["il"] != 0:
            reasons.append("off_layer_il_nonzero")
        if offline != 0:
            reasons.append("off_layer_offline_aot_nonzero")
    elif arm == "on":
        if offline <= 0:
            reasons.append("on_layer_offline_aot_zero")
    return reasons


# --------------------------------------------------------------------------
# Jitcache evidence (warm-cache proof from boot.log)
# --------------------------------------------------------------------------

def parse_jitcache_lines(log_text: str) -> list[dict]:
    lines = []
    for raw in (log_text or "").splitlines():
        line = raw.strip()
        if not line.startswith("[jitcache] "):
            continue
        fields = {}
        for token in line[len("[jitcache] "):].split():
            key, sep, value = token.partition("=")
            if sep:
                fields[key] = value
        if fields:
            lines.append(fields)
    return lines


def _jitcache_fields(fields: dict) -> dict:
    out = {}
    for key in ("prepare", "commit", "aot", "tag", "vcpus", "cpus", "carried",
                "compiled", "compileRejected", "discarded", "hit", "materialize", "attach"):
        if key not in fields:
            continue
        value = fields[key]
        if key in ("aot", "tag"):
            out[key] = value.lower()
        else:
            try:
                out[key] = int(value)
            except ValueError:
                out[key] = value
    return out


def jitcache_evidence(log_text: str) -> dict:
    """Extract broker (prepare=/commit=) and worker (attach=/hit=) jitcache lines."""
    lines = parse_jitcache_lines(log_text)
    broker = [fields for fields in lines if "prepare" in fields]
    worker = [fields for fields in lines if "attach" in fields]
    return {
        "broker": _jitcache_fields(broker[-1]) if broker else {},
        "worker": _jitcache_fields(worker[-1]) if worker else {},
        "lines": len(lines),
    }


# --------------------------------------------------------------------------
# Running one runner invocation and summarizing it
# --------------------------------------------------------------------------

def find_reports(run_dir: Path) -> list[Path]:
    run_dir = Path(run_dir)
    if not run_dir.is_dir():
        return []
    return sorted(run_dir.rglob("report.json"))


def summarize_run(cfg: dict, step: dict, run_dir: Path, report, boot_log: str,
                  returncode, reused: bool, cmd: list[str], report_path: Path | None) -> dict:
    arm = step["arm"]
    reasons = []
    if returncode != 0:
        reasons.append(f"runner_exit:{returncode}")
    reasons += validate_report(report, cfg["cpus"])
    jit = jitcache_evidence(boot_log)
    if not jit["broker"]:
        reasons.append("jitcache_line_missing")
    elif step["phase"] == "pair" and jit["broker"].get("prepare") != "hit_cache":
        reasons.append("warm_cache_miss:" + str(jit["broker"].get("prepare")))
    layers = layer_data(report) if isinstance(report, dict) else {}
    reasons += layer_reasons(layers, arm)
    identity, identity_sha = result_identity(report) if isinstance(report, dict) else (None, None)
    metric = report.get(NPM_METRIC) if isinstance(report, dict) else None
    tag = (jit.get("broker") or {}).get("tag")
    cache_files = []
    cache_dir = Path(cfg["cacheDir"])
    if isinstance(tag, str) and re.fullmatch(r"[0-9a-f]+", tag) and cache_dir.is_dir():
        cache_files = sorted(path.name for path in cache_dir.glob(f"{tag}-*.bin"))
    report_sha = sha256_file(report_path) if report_path and report_path.is_file() else None
    return {
        "arm": arm,
        "phase": step["phase"],
        "pair": step["pair"],
        "position": step["position"],
        "order": list(step["order"]),
        "runDir": str(run_dir),
        "reportPath": str(report_path) if report_path else None,
        "reportSha256": report_sha,
        "command": [str(item) for item in cmd],
        "returncode": returncode,
        "reused": bool(reused),
        "metric": float(metric) if _finite_positive(metric) else None,
        "valid": not reasons,
        "reasons": reasons,
        "jitcache": jit,
        "cacheFiles": cache_files,
        "layers": layers,
        "identity": identity,
        "identitySha256": identity_sha,
    }


def execute_run(cfg: dict, step: dict, runner=RUNNER, reuse: bool = False, log=print) -> dict:
    run_dir = Path(cfg["out"]) / "runs" / step["name"]
    runtime = Path(cfg["runtimes"][step["arm"]])
    cmd = build_runner_command(runner, cfg["cli"], runtime, cfg["assets"], cfg.get("assetPin"),
                               cfg["cpus"], cfg["seconds"], run_dir)
    report = None
    report_path = None
    boot_log = ""
    returncode = None
    reused = False
    if reuse:
        existing = find_reports(run_dir)
        if len(existing) == 1:
            report = read_json(existing[0])
            report_path = existing[0]
            log_path = existing[0].parent / "boot.log"
            boot_log = log_path.read_text(encoding="utf-8", errors="replace") if log_path.is_file() else ""
            returncode = 0 if isinstance(report, dict) and report.get("passed") is True else 1
            reused = True
    if report is None:
        if run_dir.exists():
            shutil.rmtree(run_dir)
        run_dir.mkdir(parents=True, exist_ok=True)
        env = build_runner_env(os.environ, cfg["cacheDir"], cfg["cpus"])
        log_path = run_dir / "runner.log"
        timeout = max(120, int(cfg["seconds"]) + 240)
        started = time.monotonic()
        with log_path.open("wb") as handle:
            try:
                proc = subprocess.run(cmd, env=env, stdin=subprocess.DEVNULL, stdout=handle,
                                      stderr=subprocess.STDOUT, timeout=timeout, check=False,
                                      creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
                returncode = proc.returncode
            except subprocess.TimeoutExpired:
                returncode = None
            except OSError as exc:
                returncode = None
                log(f"[w3] runner failed to start: {exc}")
        log(f"[w3] {step['name']} runner rc={returncode} wall={time.monotonic() - started:.1f}s")
        reports = find_reports(run_dir)
        if len(reports) == 1:
            report_path = reports[0]
            report = read_json(report_path)
            boot_path = report_path.parent / "boot.log"
            boot_log = boot_path.read_text(encoding="utf-8", errors="replace") if boot_path.is_file() else ""
        elif len(reports) > 1:
            log(f"[w3] {step['name']} ambiguous reports: {[str(p) for p in reports]}")
    return summarize_run(cfg, step, run_dir, report, boot_log, returncode, reused, cmd, report_path)


# --------------------------------------------------------------------------
# Paired statistics and gate evaluation
# --------------------------------------------------------------------------

def pair_records(runs: list[dict], pairs: int) -> list[dict]:
    by_pair: dict[int, dict[str, dict]] = {}
    for rec in runs:
        if rec.get("phase") != "pair":
            continue
        by_pair.setdefault(rec.get("pair"), {})[rec.get("arm")] = rec
    records = []
    for index in sorted(set(by_pair) | set(range(1, pairs + 1))):
        sides = by_pair.get(index, {})
        order = next((rec.get("order") for rec in sides.values()
                      if isinstance(rec.get("order"), list)), None)
        records.append({
            "pair": index,
            "order": order,
            "off": _side(sides.get("off")),
            "on": _side(sides.get("on")),
        })
    return records


def _side(rec):
    if not isinstance(rec, dict):
        return None
    side = {"ok": rec.get("valid") is True}
    if _finite_positive(rec.get("metric")):
        side["ms"] = 1000.0 * float(rec["metric"])  # installHostSeconds
    if rec.get("reasons"):
        side["reasons"] = list(rec["reasons"])
    return side


def paired_statistics(records: list[dict], allowed_gap: float, min_pairs: int) -> dict:
    """Maximum allowed slowdown when disabling offline AOT. Speedups pass."""
    invalid = []
    ratios = []
    valid_off = []
    valid_on = []
    orders_seen = set()
    previous = None
    alternating = True
    for index, record in enumerate(records, start=1):
        reasons = []
        raw_order = record.get("order")
        order = tuple(raw_order) if isinstance(raw_order, list) else None
        if order not in (("off", "on"), ("on", "off")):
            reasons.append("order_invalid")
            order = None
        else:
            if previous is not None and order == previous:
                alternating = False
            previous = order
        off = record.get("off")
        on = record.get("on")
        ms_off = off.get("ms") if isinstance(off, dict) and off.get("ok") is True else None
        ms_on = on.get("ms") if isinstance(on, dict) and on.get("ok") is True else None
        if ms_off is None:
            reasons.append("off_missing_or_invalid")
        if ms_on is None:
            reasons.append("on_missing_or_invalid")
        ratio = None
        if not reasons:
            ratio = ms_off / ms_on
            if not (math.isfinite(ratio) and ratio > 0):
                reasons.append("ratio_invalid")
        if reasons:
            invalid.append({
                "pair": record.get("pair", index),
                "index": index,
                "reasons": reasons,
                "observed": {"order": raw_order, "off": off, "on": on},
            })
            continue
        ratios.append(ratio)
        valid_off.append(ms_off)
        valid_on.append(ms_on)
        if order is not None:
            orders_seen.add(order)
    valid_pairs = len(ratios)
    eligible = (not invalid and valid_pairs >= max(1, int(min_pairs)) and alternating
                and (valid_pairs < 2 or len(orders_seen) == 2))
    stats = {
        "validPairs": valid_pairs,
        "invalidPairs": invalid,
        "eligible": bool(eligible),
        "alternating": bool(alternating) and bool(records),
        "orders": sorted("->".join(order) for order in orders_seen),
        "totalPairs": len(records),
        "ratioDefinition": "off/on",
        "ratioMedian": None,
        "ratioP95": None,
        "ratioCI95": None,
        "gap": None,
        "allowedGap": float(allowed_gap),
        "withinGap": False,
        "offMedianMs": None,
        "onMedianMs": None,
        "bootstrap": {"seed": BOOTSTRAP_SEED, "resamples": BOOTSTRAP_RESAMPLES},
    }
    if eligible:
        median_ratio = float(statistics.median(ratios))
        stats["ratioMedian"] = median_ratio
        if len(ratios) > 1:
            stats["ratioP95"] = float(statistics.quantiles(ratios, n=100, method="inclusive")[94])
        else:
            stats["ratioP95"] = float(ratios[0])
        rng = random.Random(BOOTSTRAP_SEED)
        bootstrap = sorted(statistics.median(rng.choices(ratios, k=len(ratios)))
                           for _ in range(BOOTSTRAP_RESAMPLES))
        stats["ratioCI95"] = [float(bootstrap[_CI_LOW_RANK]), float(bootstrap[_CI_HIGH_RANK])]
        stats["gap"] = median_ratio - 1.0
        stats["withinGap"] = stats["gap"] <= float(allowed_gap) + EPS
        stats["offMedianMs"] = float(statistics.median(valid_off))
        stats["onMedianMs"] = float(statistics.median(valid_on))
    return stats


def pairing_reasons(stats: dict, min_pairs: int) -> list[str]:
    reasons = []
    for entry in stats["invalidPairs"]:
        reasons.append(f"pair{entry['pair']}:" + ",".join(entry["reasons"]))
    if stats["validPairs"] < max(1, int(min_pairs)):
        reasons.append(f"insufficient_pairs:{stats['validPairs']}<{max(1, int(min_pairs))}")
    if not stats["alternating"]:
        reasons.append("order_not_alternating")
    if stats["validPairs"] >= 2 and len(stats["orders"]) < 2:
        reasons.append("both_orders_missing")
    return reasons


def _layers_summary(runs: list[dict], arm: str) -> dict:
    pair_runs = [rec for rec in runs if rec.get("phase") == "pair" and rec.get("arm") == arm]
    counts = [rec["layers"].get("instructionCounts") for rec in pair_runs
              if isinstance(rec.get("layers"), dict)]
    return {
        "runs": len(pair_runs),
        "instructionCounts": counts,
        "offlineAot": [rec["layers"].get("offlineAot") for rec in pair_runs
                       if isinstance(rec.get("layers"), dict)],
        "exitReasonCounts": [rec["layers"].get("exitReasonCounts") for rec in pair_runs
                             if isinstance(rec.get("layers"), dict)],
        "aotSyncContext": [rec["layers"].get("aotSyncContext") for rec in pair_runs
                           if isinstance(rec.get("layers"), dict)],
        "managedReturns": [rec["layers"].get("managedReturns") for rec in pair_runs
                           if isinstance(rec.get("layers"), dict)],
    }


def evaluate(evidence: dict, allowed_gap: float | None = None,
             min_pairs: int | None = None) -> dict:
    """Judge saved evidence (config + arms + runs) and return the result document."""
    if not isinstance(evidence, dict):
        raise Rejected("evidence is not an object")
    cfg = evidence.get("config")
    arms = evidence.get("arms")
    runs = evidence.get("runs")
    if not isinstance(cfg, dict) or not isinstance(arms, dict) or not isinstance(runs, list):
        raise Rejected("evidence needs config, arms and runs")
    if allowed_gap is None:
        allowed_gap = cfg.get("allowedGap", DEFAULT_ALLOWED_GAP)
    if min_pairs is None:
        min_pairs = cfg.get("minPairs", DEFAULT_MIN_PAIRS)
    if not (isinstance(allowed_gap, (int, float)) and not isinstance(allowed_gap, bool)
            and math.isfinite(allowed_gap) and allowed_gap >= 0):
        raise Rejected("allowed_gap must be a finite number >= 0")
    if not (isinstance(min_pairs, int) and not isinstance(min_pairs, bool) and min_pairs >= 1):
        raise Rejected("min_pairs must be an integer >= 1")
    pairs = cfg.get("pairs", 0)
    if not isinstance(pairs, int) or isinstance(pairs, bool) or pairs < 0:
        raise Rejected("config.pairs must be an integer >= 0")

    checks: OrderedDict[str, dict] = OrderedDict()
    checks.update(arm_checks(arms))

    run_reasons = []
    for rec in runs:
        if rec.get("valid") is not True:
            reasons = rec.get("reasons") or ["invalid"]
            label = f"{rec.get('phase')}:{rec.get('arm')}"
            if rec.get("phase") == "pair":
                label += f":pair{rec.get('pair')}"
            run_reasons.append(label + ":" + ",".join(str(item) for item in reasons))
    if not runs:
        run_reasons.append("no_runs")
    checks["runs.valid"] = {"ok": not run_reasons, "reasons": run_reasons,
                            "runs": len(runs)}

    digests = [rec.get("identitySha256") for rec in runs]
    id_reasons = []
    if any(not _is_hex64(digest) for digest in digests):
        id_reasons.append("result_identity_missing")
    unique = sorted({digest for digest in digests if _is_hex64(digest)})
    if len(unique) > 1:
        id_reasons.append("result_identity_mismatch:" + str(len(unique)))
    identity_digest = unique[0] if len(unique) == 1 and not id_reasons else None
    checks["result_identity"] = {"ok": not id_reasons, "reasons": id_reasons,
                                 "digest": identity_digest,
                                 "perRun": [{"phase": rec.get("phase"), "arm": rec.get("arm"),
                                             "pair": rec.get("pair"),
                                             "identitySha256": rec.get("identitySha256")}
                                            for rec in runs]}

    warm_reasons = []
    warmups = [rec for rec in runs if rec.get("phase") == "warmup"]
    measured = [rec for rec in runs if rec.get("phase") == "pair"]
    for arm in ARMS:
        if not any(rec.get("arm") == arm for rec in warmups):
            warm_reasons.append("warmup_missing:" + arm)
    for rec in measured:
        broker = (rec.get("jitcache") or {}).get("broker") or {}
        if broker.get("prepare") != "hit_cache":
            warm_reasons.append(f"warm_cache_miss:{rec.get('arm')}:pair{rec.get('pair')}:"
                                f"{broker.get('prepare')}")
    arm_tags = {}
    for rec in runs:
        broker = (rec.get("jitcache") or {}).get("broker") or {}
        tag = broker.get("tag")
        if isinstance(tag, str) and re.fullmatch(r"[0-9a-f]+", tag):
            arm_tags.setdefault(rec.get("arm"), set()).add(tag)
        if rec.get("arm") in ARMS and broker.get("prepare") == "hit_cache" and not rec.get("cacheFiles"):
            warm_reasons.append(f"cache_file_missing:{rec.get('arm')}:pair{rec.get('pair')}")
    for arm in ARMS:
        tags = arm_tags.get(arm) or set()
        if not tags:
            warm_reasons.append("jitcache_tag_missing:" + arm)
        elif not any(rec.get("arm") == arm and rec.get("cacheFiles") for rec in runs):
            warm_reasons.append("cache_file_missing:" + arm)
    if arm_tags.get("off") and arm_tags.get("on") and (arm_tags["off"] & arm_tags["on"]):
        warm_reasons.append("jitcache_tag_shared_between_arms")
    checks["warm_cache"] = {"ok": not warm_reasons, "reasons": warm_reasons,
                            "cacheDir": cfg.get("cacheDir"),
                            "armTags": {arm: sorted(tags) for arm, tags in arm_tags.items()}}

    layer_problems = []
    for rec in runs:
        for reason in layer_reasons(rec.get("layers"), rec.get("arm")):
            label = f"{rec.get('phase')}:{rec.get('arm')}"
            if rec.get("phase") == "pair":
                label += f":pair{rec.get('pair')}"
            layer_problems.append(label + ":" + reason)
    checks["layers"] = {"ok": not layer_problems, "reasons": layer_problems,
                        "off": _layers_summary(runs, "off"),
                        "on": _layers_summary(runs, "on")}

    records = pair_records(runs, pairs)
    stats = paired_statistics(records, allowed_gap, min_pairs)
    pairing = pairing_reasons(stats, min_pairs)
    checks["pairing"] = {"ok": not pairing, "reasons": pairing,
                         "validPairs": stats["validPairs"], "totalPairs": stats["totalPairs"],
                         "orders": stats["orders"], "alternating": stats["alternating"]}
    gap_reasons = []
    if not stats["eligible"]:
        gap_reasons.append("statistics_not_eligible")
    elif not stats["withinGap"]:
        gap_reasons.append(f"gap_exceeds_allowed:{stats['gap']:.6f}>{float(allowed_gap):.6f}")
    checks["gap"] = {"ok": not gap_reasons, "reasons": gap_reasons,
                     "gap": stats["gap"], "allowedGap": float(allowed_gap),
                     "withinGap": stats["withinGap"]}

    passed = all(check["ok"] for check in checks.values())
    reasons = []
    for name, check in checks.items():
        for reason in check["reasons"]:
            reasons.append(f"{name}:{reason}")
    return {
        "schema": SCHEMA,
        "kind": KIND,
        "createdAt": _now_iso(),
        "metric": NPM_METRIC,
        "runner": str(RUNNER),
        "config": {**cfg, "allowedGap": float(allowed_gap), "minPairs": int(min_pairs)},
        "arms": arms,
        "warmups": [{"arm": rec.get("arm"), "valid": rec.get("valid"), "metric": rec.get("metric"),
                     "reasons": rec.get("reasons"),
                     "jitcache": (rec.get("jitcache") or {}).get("broker") or {},
                     "reportPath": rec.get("reportPath")}
                    for rec in warmups],
        "pairs": [
            {
                "pair": rec["pair"], "order": rec["order"],
                "off": _side_summary(rec["off"]),
                "on": _side_summary(rec["on"]),
            }
            for rec in records
        ],
        "statistics": stats,
        "layers": checks["layers"],
        "identity": {"consistent": not id_reasons, "digest": identity_digest,
                     "perRun": checks["result_identity"]["perRun"]},
        "checks": checks,
        "reasons": reasons,
        "passed": passed,
        "status": "pass" if passed else "fail",
    }


def _side_summary(side):
    if not isinstance(side, dict):
        return None
    return {"ok": side.get("ok"), "ms": side.get("ms"), "reasons": side.get("reasons", [])}


# --------------------------------------------------------------------------
# Staging two runtimes from one base runtime + two AOT DLLs
# --------------------------------------------------------------------------

def _mirror_tree(src: Path, dst: Path) -> None:
    src = Path(src)
    dst = Path(dst)
    for root, _dirs, files in os.walk(src):
        rel = Path(root).relative_to(src)
        (dst / rel).mkdir(parents=True, exist_ok=True)
        for name in files:
            # The runtime owner requires a private, single-link file for each input.
            path = Path(root) / name
            if path.is_symlink():
                raise Rejected(f"linked runtime input: {path}")
            shutil.copy2(path, dst / rel / name)


def stage_runtime(base_runtime, dll, dest_root) -> Path:
    """Copy a private runtime and install the arm's DLL and matching sidecar.

    The staged worker and kernel must each have a single link for the owner check.
    """
    base_runtime = Path(base_runtime)
    dll = Path(dll)
    dest_root = Path(dest_root)
    if not base_runtime.is_dir():
        raise Rejected(f"base runtime not found: {base_runtime}")
    if not dll.is_file():
        raise Rejected(f"AOT DLL not found: {dll}")
    sidecar = dll.with_suffix(".json")
    if not sidecar.is_file():
        raise Rejected(f"AOT sidecar not found: {sidecar}")
    base_root = base_runtime.parent
    if dest_root.exists():
        shutil.rmtree(dest_root)
    dest_worker = dest_root / "worker"
    dest_x64 = dest_root / "x64"
    _mirror_tree(base_runtime, dest_worker)
    if (base_root / "x64").is_dir():
        _mirror_tree(base_root / "x64", dest_x64)
    for target in (dest_worker, dest_x64):
        if not target.is_dir():
            continue
        for name in (AOT_DLL_NAME, AOT_SIDECAR_NAME):
            path = target / name
            if path.exists() or path.is_symlink():
                path.unlink()
        shutil.copy2(dll, target / AOT_DLL_NAME)
        shutil.copy2(sidecar, target / AOT_SIDECAR_NAME)
        stale = target / "aot.path"
        if stale.exists():
            stale.unlink()
    return dest_worker


# --------------------------------------------------------------------------
# Configuration, validation and orchestration
# --------------------------------------------------------------------------

def validate_config_numbers(pairs, warmups, min_pairs, allowed_gap, cpus, seconds) -> list[str]:
    problems = []
    if not (isinstance(pairs, int) and not isinstance(pairs, bool) and pairs >= 1):
        problems.append("--pairs must be an integer >= 1")
    if not (isinstance(warmups, int) and not isinstance(warmups, bool) and warmups >= 0):
        problems.append("--warmups must be an integer >= 0")
    if not (isinstance(min_pairs, int) and not isinstance(min_pairs, bool) and min_pairs >= 1):
        problems.append("--min-pairs must be an integer >= 1")
    if not (isinstance(allowed_gap, (int, float)) and not isinstance(allowed_gap, bool)
            and math.isfinite(allowed_gap) and allowed_gap >= 0):
        problems.append("--allowed-gap must be a finite number >= 0")
    if not (isinstance(cpus, int) and not isinstance(cpus, bool) and 1 <= cpus <= 8):
        problems.append("--cpus must be an integer in 1..8")
    if not (isinstance(seconds, int) and not isinstance(seconds, bool) and seconds > 0):
        problems.append("--seconds must be an integer > 0")
    return problems


def validate_paths(cfg: dict, runner: Path) -> list[str]:
    problems = []
    runner = Path(runner)
    if not runner.is_file():
        problems.append(f"runner not found: {runner}")
    cli = Path(cfg["cli"])
    if not cli.is_file():
        problems.append(f"cli not found: {cli}")
    assets = Path(cfg["assets"])
    manifest = assets / "manifest.json"
    if not manifest.is_file():
        problems.append(f"assets manifest not found: {manifest}")
    elif cfg.get("assetPin") and sha256_file(manifest).lower() != str(cfg["assetPin"]).lower():
        problems.append("asset pin mismatch for " + str(manifest))
    for arm in ARMS:
        runtime = Path(cfg["runtimes"][arm])
        if not runtime.is_dir():
            problems.append(f"{arm} runtime not found: {runtime}")
            continue
        for name in ("Chrix.Worker.dll", "chrix-device-shim.dll", AOT_DLL_NAME, AOT_SIDECAR_NAME):
            if not (runtime / name).is_file():
                problems.append(f"{arm} runtime missing {name}: {runtime}")
        kernel = runtime.parent / "x64" / "chrix-kernel.dll"
        if not kernel.is_file():
            problems.append(f"{arm} runtime missing x64/chrix-kernel.dll: {runtime.parent}")
    return problems


def run_compare(cfg: dict, runner=RUNNER, log=print) -> dict:
    """Run the planned warmups + pairs through the existing runner and judge them."""
    out = Path(cfg["out"])
    out.mkdir(parents=True, exist_ok=True)
    Path(cfg["cacheDir"]).mkdir(parents=True, exist_ok=True)
    steps = plan_runs(cfg["pairs"], cfg["warmups"])
    records = []
    for step in steps:
        record = execute_run(cfg, step, runner=runner, reuse=bool(cfg.get("reuse")), log=log)
        records.append(record)
        log(f"[w3] {step['name']} valid={record['valid']} metric={record['metric']} "
            f"reasons={record['reasons'][:3]}")
    arms = {arm: runtime_identity(cfg["runtimes"][arm]) for arm in ARMS}
    evidence = {
        "schema": SCHEMA,
        "kind": KIND,
        "createdAt": _now_iso(),
        "config": {**cfg, "runner": str(runner)},
        "arms": arms,
        "runs": records,
    }
    save_json(out / "runs.json", evidence)
    result = evaluate(evidence, allowed_gap=cfg["allowedGap"], min_pairs=cfg["minPairs"])
    result["runner"] = str(runner)
    save_json(out / "result.json", result)
    return result


def _resolve_runtimes(args, out: Path, dry_run: bool) -> dict:
    direct = args.off_runtime is not None or args.on_runtime is not None
    staged = (args.base_runtime is not None or args.off_dll is not None
              or args.on_dll is not None)
    if direct and staged:
        raise Rejected("use either --off-runtime/--on-runtime or --base-runtime/--off-dll/--on-dll")
    if direct:
        if args.off_runtime is None or args.on_runtime is None:
            raise Rejected("--off-runtime and --on-runtime must be given together")
        return {"off": Path(args.off_runtime).resolve(), "on": Path(args.on_runtime).resolve()}
    if staged:
        missing = [flag for flag, value in (("--base-runtime", args.base_runtime),
                                            ("--off-dll", args.off_dll),
                                            ("--on-dll", args.on_dll)) if value is None]
        if missing:
            raise Rejected("staging needs all of --base-runtime, --off-dll, --on-dll (missing "
                           + ", ".join(missing) + ")")
        if dry_run:
            return {"off": out / "stage" / "off" / "worker", "on": out / "stage" / "on" / "worker"}
        if not Path(args.base_runtime).is_dir():
            raise Rejected(f"base runtime not found: {args.base_runtime}")
        return {
            "off": stage_runtime(args.base_runtime, args.off_dll, out / "stage" / "off"),
            "on": stage_runtime(args.base_runtime, args.on_dll, out / "stage" / "on"),
        }
    raise Rejected("give --off-runtime/--on-runtime or --base-runtime/--off-dll/--on-dll")


def _print_result(result: dict, log=print) -> None:
    stats = result.get("statistics") or {}
    log(f"[w3] arms: off={result['arms']['off'].get('offlineAot')} "
        f"on={result['arms']['on'].get('offlineAot')}")
    for check_name, check in (result.get("checks") or {}).items():
        state = "ok" if check.get("ok") else "FAIL"
        detail = "" if check.get("ok") else " :: " + "; ".join(check.get("reasons") or [])
        log(f"[w3] check {check_name}: {state}{detail}")
    log(f"[w3] pairs valid={stats.get('validPairs')}/{stats.get('totalPairs')} "
        f"eligible={stats.get('eligible')} ratioMedian={stats.get('ratioMedian')} "
        f"gap={stats.get('gap')} allowed={stats.get('allowedGap')} "
        f"withinGap={stats.get('withinGap')}")
    log(f"[w3] result: {result.get('status')}")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", type=Path,
                    help="evidence directory (runs.json, result.json, runs/, jitcache/)")
    ap.add_argument("--analyze", type=Path, metavar="OUT",
                    help="re-judge an existing <OUT>/runs.json without running any load")
    ap.add_argument("--off-runtime", type=Path,
                    help="worker runtime dir for the offline-AOT-off arm (passed to the runner --runtime)")
    ap.add_argument("--on-runtime", type=Path,
                    help="worker runtime dir for the offline-AOT-on arm")
    ap.add_argument("--base-runtime", type=Path,
                    help="base worker runtime dir; with --off-dll/--on-dll stages both arms under <out>/stage")
    ap.add_argument("--off-dll", type=Path,
                    help="dynjit-only chrix-aot.dll (offline AOT disabled)")
    ap.add_argument("--on-dll", type=Path,
                    help="hybrid-aot-dynjit chrix-aot.dll (offline AOT enabled)")
    ap.add_argument("--cli", type=Path, help="chrix.exe passed to the runner --cli")
    ap.add_argument("--assets", type=Path, help="assets dir containing manifest.json/job.cpio")
    ap.add_argument("--asset-pin", default="", help="optional manifest.json sha256 pin")
    ap.add_argument("--runner", type=Path, default=RUNNER,
                    help="existing runner script (default tests/software/native-ubuntu.py)")
    ap.add_argument("--cpus", type=int, default=DEFAULT_CPUS)
    ap.add_argument("--seconds", type=int, default=DEFAULT_SECONDS,
                    help="guest timeout passed to the runner --seconds")
    ap.add_argument("--pairs", type=int, default=DEFAULT_PAIRS,
                    help="measured off/on pairs with alternating order")
    ap.add_argument("--warmups", type=int, default=DEFAULT_WARMUPS,
                    help="unmeasured warm-cache runs per arm before the measured pairs")
    ap.add_argument("--min-pairs", type=int, default=None,
                    help="minimum valid pairs for the paired median gate (default 1)")
    ap.add_argument("--allowed-gap", type=float, default=None,
                    help=f"allowed |median(on/off)-1| (default {DEFAULT_ALLOWED_GAP})")
    ap.add_argument("--cache-dir", type=Path,
                    help="shared CHRIX_JITCACHE_DIR for every run (default <out>/jitcache)")
    ap.add_argument("--reuse", action="store_true",
                    help="reuse an existing report.json under each planned run dir")
    ap.add_argument("--dry-run", action="store_true",
                    help="print the planned runner commands without running anything")
    ap.add_argument("--json", action="store_true", help="print the result JSON to stdout")
    args = ap.parse_args(argv)

    if args.analyze is not None:
        out = args.analyze.resolve()
        evidence = read_json(out / "runs.json")
        if not isinstance(evidence, dict):
            print(f"w3: cannot read evidence: {out / 'runs.json'}", file=sys.stderr)
            return 2
        try:
            result = evaluate(evidence, allowed_gap=args.allowed_gap, min_pairs=args.min_pairs)
        except Rejected as exc:
            print(f"w3: {exc}", file=sys.stderr)
            return 2
        result["runner"] = (evidence.get("config") or {}).get("runner", str(args.runner))
        save_json(out / "result.json", result)
        _print_result(result)
        if args.json:
            print(json.dumps(result, indent=2, allow_nan=False))
        return 0 if result["passed"] else 1

    problems = validate_config_numbers(args.pairs, args.warmups,
                                       DEFAULT_MIN_PAIRS if args.min_pairs is None else args.min_pairs,
                                       DEFAULT_ALLOWED_GAP if args.allowed_gap is None else args.allowed_gap,
                                       args.cpus, args.seconds)
    if problems:
        for problem in problems:
            print("w3: " + problem, file=sys.stderr)
        return 2
    if args.out is None:
        print("w3: --out is required", file=sys.stderr)
        return 2
    if args.cli is None or args.assets is None:
        print("w3: --cli and --assets are required", file=sys.stderr)
        return 2
    out = args.out.resolve()
    allowed_gap = DEFAULT_ALLOWED_GAP if args.allowed_gap is None else float(args.allowed_gap)
    min_pairs = DEFAULT_MIN_PAIRS if args.min_pairs is None else int(args.min_pairs)
    try:
        runtimes = _resolve_runtimes(args, out, args.dry_run)
    except Rejected as exc:
        print(f"w3: {exc}", file=sys.stderr)
        return 2
    cache_dir = (args.cache_dir or (out / "jitcache")).resolve()
    cfg = {
        "out": str(out),
        "cacheDir": str(cache_dir),
        "runtimes": {arm: str(runtimes[arm]) for arm in ARMS},
        "cli": str(args.cli.resolve()),
        "assets": str(args.assets.resolve()),
        "assetPin": args.asset_pin or "",
        "cpus": int(args.cpus),
        "seconds": int(args.seconds),
        "pairs": int(args.pairs),
        "warmups": int(args.warmups),
        "minPairs": int(min_pairs),
        "allowedGap": float(allowed_gap),
        "reuse": bool(args.reuse),
    }
    if args.dry_run:
        for step in plan_runs(cfg["pairs"], cfg["warmups"]):
            run_dir = out / "runs" / step["name"]
            cmd = build_runner_command(args.runner, cfg["cli"], cfg["runtimes"][step["arm"]],
                                       cfg["assets"], cfg["assetPin"], cfg["cpus"],
                                       cfg["seconds"], run_dir)
            print("w3:", step["phase"], step["name"], "::", " ".join(cmd))
        print(f"w3: dry-run: {len(plan_runs(cfg['pairs'], cfg['warmups']))} runs, "
              f"cache-dir={cache_dir}, allowed-gap={allowed_gap}")
        return 0
    problems = validate_paths(cfg, args.runner)
    if problems:
        for problem in problems:
            print("w3: " + problem, file=sys.stderr)
        return 2
    result = run_compare(cfg, runner=args.runner)
    _print_result(result)
    if args.json:
        print(json.dumps(result, indent=2, allow_nan=False))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
