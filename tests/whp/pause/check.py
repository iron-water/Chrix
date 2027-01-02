#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Validate a chrix.whp-pause/1 report produced by tests/whp/pause/whp_pause.exe.

Every expected value is re-derived from the raw sample readings (host monotonic
microseconds, guest-visible TSC, partition reference time in 100 ns units) so a
tampered or internally inconsistent report is rejected.  Passing this validator
means, on the machine that produced the report:

  * two independent real WHP partitions ran: the paused one in-process, the
    independent one in a child process;
  * virtual time tracked host time during the control window;
  * WHvSuspendPartitionTime returned S_OK and, while no vCPU ran, the partition
    reference time stayed flat for the whole pause window (default short or the
    explicit 60 s parameter);
  * the first WHvRunVirtualProcessor after the window resumed time without a
    catch-up jump, so the guest-visible TSC did not advance across the pause;
  * the independent partition and a host-side ticker kept making progress while
    partition A was suspended;
  * after WHvResumePartitionTime virtual time tracked host time again.

Usage:
  python -B tests/whp/pause/check.py .work/whp-pause/report-400ms.json --expect-pause-ms 400
  python -B tests/whp/pause/check.py .work/whp-pause/report-60000ms.json --expect-pause-ms 60000 --require-long
  python -B tests/whp/pause/check.py .work/whp-pause/report-400ms.json --self-test
"""

import argparse
import copy
import json
import math
import sys

REF_TICKS_PER_MS = 10000.0  # WHP reference time is documented in 100 ns units.
REQUIRED_EXPORTS = (
    "WHvCreatePartition",
    "WHvSetupPartition",
    "WHvDeletePartition",
    "WHvSetPartitionProperty",
    "WHvGetPartitionProperty",
    "WHvMapGpaRange",
    "WHvCreateVirtualProcessor",
    "WHvDeleteVirtualProcessor",
    "WHvRunVirtualProcessor",
    "WHvSetVirtualProcessorRegisters",
    "WHvSuspendPartitionTime",
    "WHvResumePartitionTime",
)
PAUSED_TSC_SAMPLES = ("warm", "controlStart", "controlEnd", "firstRunAfterSuspend", "resumeStart", "resumeEnd")
PAUSED_PROPERTY_SAMPLES = ("suspendPropertyStart", "suspendPropertyEnd")
INDEPENDENT_SAMPLES = ("warm", "controlStart", "controlEnd", "pauseStart", "pauseEnd", "resumeStart", "resumeEnd")
EXPECTED_CHECKS = (
    "whp-available",
    "setup-paused-partition",
    "setup-independent-partition",
    "tsc-read-samples",
    "suspend-resume-hresult",
    "control-tracks-host",
    "tsc-calibration",
    "pause-host-window",
    "pause-property-frozen",
    "pause-guest-tsc-after-window",
    "independent-partition-progress",
    "host-independent-task-progress",
    "resume-tracks-host",
)


def is_number(value):
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)


def close(actual, expected, abs_tol, rel_tol=0.0):
    return abs(actual - expected) <= max(abs_tol, rel_tol * abs(expected))


def fmt(value):
    if isinstance(value, float):
        return f"{value:.3f}"
    return str(value)


class Validator:
    def __init__(self, report):
        self.report = report
        self.errors = []
        self.lines = []

    def fail(self, message):
        self.errors.append(message)

    def check(self, condition, name, detail=""):
        if condition:
            self.lines.append(f"ok   {name}" + (f": {detail}" if detail else ""))
        else:
            self.errors.append(f"{name}: {detail}" if detail else name)
        return bool(condition)

    def number(self, obj, path):
        value = obj
        for key in path:
            if not isinstance(value, dict) or key not in value:
                self.fail(f"missing number {'.'.join(path)}")
                return None
            value = value[key]
        if not is_number(value):
            self.fail(f"{'.'.join(path)} is not a finite number: {value!r}")
            return None
        return float(value)

    def boolean(self, obj, path):
        value = obj
        for key in path:
            if not isinstance(value, dict) or key not in value:
                self.fail(f"missing boolean {'.'.join(path)}")
                return None
            value = value[key]
        if not isinstance(value, bool):
            self.fail(f"{'.'.join(path)} is not a boolean: {value!r}")
            return None
        return value

    def sample(self, samples, name, kind, container):
        node = samples.get(name) if isinstance(samples, dict) else None
        if not isinstance(node, dict):
            self.fail(f"samples.{container}.{name} is missing")
            return None
        ok = True
        if node.get("kind") != kind:
            self.fail(f"samples.{container}.{name}.kind is {node.get('kind')!r}, expected {kind!r}")
            ok = False
        if node.get("ok") is not True:
            self.fail(f"samples.{container}.{name}.ok is not true")
            ok = False
        if node.get("referenceOk") is not True:
            self.fail(f"samples.{container}.{name}.referenceOk is not true")
            ok = False
        for key in ("hostMonoUs", "referenceTime"):
            if not is_number(node.get(key)):
                self.fail(f"samples.{container}.{name}.{key} is missing or not numeric")
                ok = False
        if kind == "tsc":
            if node.get("exitReasonName") != "IoPortAccess":
                self.fail(f"samples.{container}.{name}.exitReasonName is {node.get('exitReasonName')!r}, expected 'IoPortAccess'")
                ok = False
            if not is_number(node.get("tsc")):
                self.fail(f"samples.{container}.{name}.tsc is missing or not numeric")
                ok = False
            if node.get("hr") != "0x00000000":
                self.fail(f"samples.{container}.{name}.hr is {node.get('hr')!r}, expected '0x00000000'")
                ok = False
        return node if ok else None

    def run(self, expect_pause_ms=None, require_long=False):
        report = self.report
        if not isinstance(report, dict):
            self.fail("report is not a JSON object")
            return self

        # ---- envelope ----------------------------------------------------------------
        self.check(report.get("schema") == "chrix.whp-pause/1", "schema", str(report.get("schema")))
        self.check(report.get("ok") is True, "report.ok", str(report.get("ok")))

        api = report.get("api") if isinstance(report.get("api"), dict) else {}
        exports = api.get("exports") if isinstance(api.get("exports"), dict) else {}
        missing = [name for name in REQUIRED_EXPORTS if exports.get(name) is not True]
        self.check(api.get("loaded") is True and not missing and api.get("hypervisorPresent") is True,
                   "whp-available",
                   f"loaded={api.get('loaded')} hypervisorPresent={api.get('hypervisorPresent')} missingExports={missing}")

        parts = report.get("partitions") if isinstance(report.get("partitions"), dict) else {}
        paused = parts.get("paused") if isinstance(parts.get("paused"), dict) else {}
        steps = paused.get("steps") if isinstance(paused.get("steps"), dict) else {}
        step_names = ("createPartition", "setProcessorCount", "setExtendedVmExits", "setupPartition",
                      "mapGpaRange", "createVirtualProcessor", "setRegisters")
        bad_steps = [name for name in step_names if not (isinstance(steps.get(name), dict) and steps[name].get("ok") is True)]
        cleanup = paused.get("cleanup") if isinstance(paused.get("cleanup"), dict) else {}
        bad_cleanup = [name for name in ("deleteVirtualProcessor", "deletePartition")
                       if not (isinstance(cleanup.get(name), dict) and cleanup[name].get("ok") is True)]
        self.check(paused.get("ready") is True and not bad_steps, "paused-partition-setup",
                   f"stepsOk={not bad_steps} badSteps={bad_steps}")
        self.check(not bad_cleanup, "paused-partition-cleanup", f"badCleanup={bad_cleanup}")

        independent = parts.get("independent") if isinstance(parts.get("independent"), dict) else {}
        self.check(independent.get("ready") is True and independent.get("mode") == "child-process",
                   "independent-partition-child-process",
                   f"mode={independent.get('mode')} ready={independent.get('ready')} pid={independent.get('pid')}")

        host = report.get("host") if isinstance(report.get("host"), dict) else {}
        requested = host.get("pauseRequestedMs")
        if not isinstance(requested, int) or isinstance(requested, bool) or requested < 10:
            self.fail(f"host.pauseRequestedMs is invalid: {requested!r}")
            return self
        if expect_pause_ms is not None and requested != expect_pause_ms:
            self.fail(f"host.pauseRequestedMs is {requested}, expected {expect_pause_ms}")
        self.check(True, "pause-parameter", f"requestedMs={requested}")
        self.check(host.get("longAllowed") is True or requested <= 5000, "pause-long-flag",
                   f"longAllowed={host.get('longAllowed')} requestedMs={requested}")
        if require_long:
            self.check(requested > 5000, "require-long", f"requestedMs={requested}")

        # ---- raw samples -------------------------------------------------------------
        samples = report.get("samples") if isinstance(report.get("samples"), dict) else {}
        p_samples = samples.get("paused") if isinstance(samples.get("paused"), dict) else {}
        b_samples = samples.get("independent") if isinstance(samples.get("independent"), dict) else {}
        p = {}
        for name in PAUSED_TSC_SAMPLES:
            p[name] = self.sample(p_samples, name, "tsc", "paused")
        prop = {}
        for name in PAUSED_PROPERTY_SAMPLES:
            prop[name] = self.sample(p_samples, name, "property", "paused")
        b = {}
        for name in INDEPENDENT_SAMPLES:
            b[name] = self.sample(b_samples, name, "tsc", "independent")
        if any(node is None for node in list(p.values()) + list(prop.values()) + list(b.values())):
            return self
        self.check(True, "sample-shape", "all paused/independent samples present with real exit reasons")

        # ---- re-derived windows ------------------------------------------------------
        host_control_ms = (p["controlEnd"]["hostMonoUs"] - p["controlStart"]["hostMonoUs"]) / 1000.0
        ref_control_ms = (p["controlEnd"]["referenceTime"] - p["controlStart"]["referenceTime"]) / REF_TICKS_PER_MS
        b_ref_control_ms = (b["controlEnd"]["referenceTime"] - b["controlStart"]["referenceTime"]) / REF_TICKS_PER_MS
        tsc_control_ticks = p["controlEnd"]["tsc"] - p["controlStart"]["tsc"]
        if host_control_ms <= 0 or tsc_control_ticks <= 0:
            self.fail(f"control window is degenerate: hostMs={host_control_ms} tscTicks={tsc_control_ticks}")
            return self
        tsc_per_ms = tsc_control_ticks / host_control_ms

        control_tol = max(5.0, 0.10 * host_control_ms)
        self.check(close(ref_control_ms, host_control_ms, control_tol) and close(b_ref_control_ms, host_control_ms, control_tol),
                   "control-tracks-host",
                   f"hostMs={fmt(host_control_ms)} pausedRefMs={fmt(ref_control_ms)} independentRefMs={fmt(b_ref_control_ms)}")

        host_tsc_per_ms = (self.number(host, ("hostTscHz",)) or 0.0) / 1000.0
        self.check(host_tsc_per_ms > 0 and abs(tsc_per_ms - host_tsc_per_ms) / host_tsc_per_ms <= 0.15,
                   "tsc-calibration",
                   f"partitionTscPerMs={fmt(tsc_per_ms)} hostTscPerMs={fmt(host_tsc_per_ms)}")

        prop_host_ms = (prop["suspendPropertyEnd"]["hostMonoUs"] - prop["suspendPropertyStart"]["hostMonoUs"]) / 1000.0
        prop_ref_ms = (prop["suspendPropertyEnd"]["referenceTime"] - prop["suspendPropertyStart"]["referenceTime"]) / REF_TICKS_PER_MS
        pause_tol = max(50.0, 0.05 * requested)
        self.check(abs(prop_host_ms - requested) <= pause_tol, "pause-host-window",
                   f"requestedMs={requested} propertyHostMs={fmt(prop_host_ms)} tolMs={fmt(pause_tol)}")

        frozen_tol = max(1.5, 0.0005 * requested)
        self.check(0.0 <= prop_ref_ms <= frozen_tol and (prop_host_ms <= 0 or prop_ref_ms <= 0.01 * prop_host_ms),
                   "pause-property-frozen",
                   f"propertyHostMs={fmt(prop_host_ms)} propertyRefMs={fmt(prop_ref_ms)} tolMs={fmt(frozen_tol)}")

        guest_tsc_ms = (p["firstRunAfterSuspend"]["tsc"] - p["controlEnd"]["tsc"]) / tsc_per_ms
        guest_ref_ms = (p["firstRunAfterSuspend"]["referenceTime"] - p["controlEnd"]["referenceTime"]) / REF_TICKS_PER_MS
        prop_to_run_ms = (p["firstRunAfterSuspend"]["referenceTime"] - prop["suspendPropertyEnd"]["referenceTime"]) / REF_TICKS_PER_MS
        self.check(0.0 <= guest_tsc_ms <= frozen_tol and 0.0 <= guest_ref_ms <= frozen_tol and
                   0.0 <= prop_to_run_ms <= 2.0,
                   "pause-guest-tsc-after-window",
                   f"guestTscMs={fmt(guest_tsc_ms)} guestRefMs={fmt(guest_ref_ms)} propertyEndToRunRefMs={fmt(prop_to_run_ms)}")

        pause_host_ms = (p["firstRunAfterSuspend"]["hostMonoUs"] - p["controlEnd"]["hostMonoUs"]) / 1000.0
        indep_host_ms = (b["pauseEnd"]["hostMonoUs"] - b["pauseStart"]["hostMonoUs"]) / 1000.0
        indep_ref_ms = (b["pauseEnd"]["referenceTime"] - b["pauseStart"]["referenceTime"]) / REF_TICKS_PER_MS
        indep_tsc_ms = (b["pauseEnd"]["tsc"] - b["pauseStart"]["tsc"]) / tsc_per_ms
        indep_tol = max(5.0, 0.10 * indep_host_ms)
        self.check(indep_host_ms > 0 and close(indep_host_ms, pause_host_ms, max(5.0, 0.05 * pause_host_ms)) and
                   close(indep_ref_ms, indep_host_ms, indep_tol) and close(indep_tsc_ms, indep_host_ms, indep_tol) and
                   indep_ref_ms > 0.5 * indep_host_ms,
                   "independent-partition-progress",
                   f"independentHostMs={fmt(indep_host_ms)} independentRefMs={fmt(indep_ref_ms)} "
                   f"independentTscMs={fmt(indep_tsc_ms)} pausedHostMs={fmt(pause_host_ms)}")

        pause_window = report.get("windows", {}).get("pause", {}) if isinstance(report.get("windows"), dict) else {}
        ticks = pause_window.get("tickerTicks")
        ticker_elapsed = self.number(pause_window, ("tickerElapsedMs",))
        min_ticks = max(3, int(pause_host_ms / 100.0))
        self.check(isinstance(ticks, int) and not isinstance(ticks, bool) and ticks >= min_ticks and
                   ticker_elapsed is not None and close(ticker_elapsed, pause_host_ms, max(30.0, 0.05 * pause_host_ms)),
                   "host-independent-task-progress",
                   f"ticks={ticks} minTicks={min_ticks} tickerElapsedMs={fmt(ticker_elapsed)} pauseWindowMs={fmt(pause_host_ms)}")

        resume_host_ms = (p["resumeEnd"]["hostMonoUs"] - p["resumeStart"]["hostMonoUs"]) / 1000.0
        resume_ref_ms = (p["resumeEnd"]["referenceTime"] - p["resumeStart"]["referenceTime"]) / REF_TICKS_PER_MS
        resume_tsc_ms = (p["resumeEnd"]["tsc"] - p["resumeStart"]["tsc"]) / tsc_per_ms
        resume_gap_ms = (p["resumeStart"]["referenceTime"] - p["firstRunAfterSuspend"]["referenceTime"]) / REF_TICKS_PER_MS
        resume_tol = max(5.0, 0.10 * resume_host_ms)
        self.check(resume_host_ms > 0 and close(resume_ref_ms, resume_host_ms, resume_tol) and
                   close(resume_tsc_ms, resume_host_ms, resume_tol) and
                   0.0 <= resume_gap_ms <= max(20.0, 0.05 * resume_host_ms),
                   "resume-tracks-host",
                   f"resumeHostMs={fmt(resume_host_ms)} pausedRefMs={fmt(resume_ref_ms)} "
                   f"pausedTscMs={fmt(resume_tsc_ms)} gapAfterResumeRefMs={fmt(resume_gap_ms)}")

        # ---- consistency with the reported summary and checks ------------------------
        windows = report.get("windows") if isinstance(report.get("windows"), dict) else {}
        self.compare_window(windows.get("control") if isinstance(windows.get("control"), dict) else {}, "control", {
            "hostMs": host_control_ms,
            "pausedRefMs": ref_control_ms,
            "pausedTscMs": (p["controlEnd"]["tsc"] - p["controlStart"]["tsc"]) / tsc_per_ms,
            "independentRefMs": b_ref_control_ms,
            "tscCalibrationTicksPerMs": tsc_per_ms,
        })
        self.compare_window(pause_window, "pause", {
            "propertyHostMs": prop_host_ms,
            "propertyRefMs": prop_ref_ms,
            "hostMs": pause_host_ms,
            "guestTscAfterPauseMs": guest_tsc_ms,
            "guestRefAfterPauseMs": guest_ref_ms,
            "propertyToRunRefMs": prop_to_run_ms,
            "independentHostMs": indep_host_ms,
            "independentRefMs": indep_ref_ms,
            "independentTscMs": indep_tsc_ms,
        })
        self.check(pause_window.get("suspendHr") == "0x00000000" and pause_window.get("resumeHr") == "0x00000000",
                   "suspend-resume-hresult",
                   f"suspendHr={pause_window.get('suspendHr')} resumeHr={pause_window.get('resumeHr')}")
        self.compare_window(windows.get("resume") if isinstance(windows.get("resume"), dict) else {}, "resume", {
            "hostMs": resume_host_ms,
            "pausedRefMs": resume_ref_ms,
            "pausedTscMs": resume_tsc_ms,
            "gapAfterResumeRefMs": resume_gap_ms,
        })

        checks = report.get("checks")
        if not isinstance(checks, list):
            self.fail("checks is missing or not an array")
        else:
            by_id = {entry.get("id"): entry for entry in checks if isinstance(entry, dict)}
            missing_ids = [cid for cid in EXPECTED_CHECKS if cid not in by_id]
            failed_ids = [entry.get("id") for entry in checks if isinstance(entry, dict) and entry.get("ok") is not True]
            self.check(not missing_ids and not failed_ids, "checks-list",
                       f"missing={missing_ids} failed={failed_ids}")
        return self

    def compare_window(self, actual, name, expected):
        for key, value in expected.items():
            reported = actual.get(key)
            if not is_number(reported):
                self.fail(f"windows.{name}.{key} is missing or not numeric")
                continue
            if not close(float(reported), value, 0.05, 0.001):
                self.fail(f"windows.{name}.{key}={reported} does not match raw samples ({value:.3f})")


def tamper_cases():
    """Each mutator corrupts one property; the validator must reject all of them."""

    def set_path(path, value):
        def mutate(report):
            node = report
            for key in path[:-1]:
                node = node[key]
            node[path[-1]] = value
        return mutate

    def add_path(path, delta):
        def mutate(report):
            node = report
            for key in path[:-1]:
                node = node[key]
            node[path[-1]] = node[path[-1]] + delta
        return mutate

    def drop_export(report):
        report["api"]["exports"]["WHvSuspendPartitionTime"] = False

    def break_cleanup(report):
        report["partitions"]["paused"]["cleanup"]["deletePartition"]["ok"] = False

    def fail_check(report):
        for entry in report["checks"]:
            if entry["id"] == "pause-property-frozen":
                entry["ok"] = False

    def slow_independent(report):
        start = report["samples"]["independent"]["pauseStart"]
        end = report["samples"]["independent"]["pauseEnd"]
        end["tsc"] = start["tsc"] + 1000
        end["referenceTime"] = start["referenceTime"] + 100

    return [
        ("paused virtual time advances", add_path(["samples", "paused", "suspendPropertyEnd", "referenceTime"], 400 * 10000)),
        ("guest TSC jumps after pause", add_path(["samples", "paused", "firstRunAfterSuspend", "tsc"], 400 * 2879900)),
        ("independent partition stalls", slow_independent),
        ("ticker stalls", set_path(["windows", "pause", "tickerTicks"], 1)),
        ("summary mismatch", set_path(["windows", "pause", "propertyRefMs"], 12.5)),
        ("missing export", drop_export),
        ("cleanup failure", break_cleanup),
        ("failed inner check", fail_check),
        ("wrong schema", set_path(["schema"], "chrix.whp-pause/0")),
        ("report not ok", set_path(["ok"], False)),
    ]


def self_test(report):
    base = Validator(report).run()
    failures = []
    if base.errors:
        print("SELF-TEST base report is not valid:", file=sys.stderr)
        for error in base.errors:
            print("  " + error, file=sys.stderr)
        return 1
    for name, mutate in tamper_cases():
        candidate = copy.deepcopy(report)
        mutate(candidate)
        result = Validator(candidate).run()
        if result.errors:
            print(f"ok   rejects tampered report: {name} ({result.errors[0]})")
        else:
            print(f"FAIL accepted tampered report: {name}")
            failures.append(name)
    if failures:
        print(f"self-test: {len(failures)} tamper cases were not detected")
        return 1
    print(f"self-test: all {len(tamper_cases())} tamper cases rejected")
    return 0


def main(argv):
    parser = argparse.ArgumentParser(description="Validate a chrix.whp-pause/1 report.")
    parser.add_argument("report", help="path to report JSON written by whp_pause.exe --out")
    parser.add_argument("--expect-pause-ms", type=int, default=None, help="require host.pauseRequestedMs to equal this")
    parser.add_argument("--require-long", action="store_true", help="require a pause window above 5000 ms")
    parser.add_argument("--self-test", action="store_true", help="also check that tampered reports are rejected")
    parser.add_argument("--quiet", action="store_true", help="only print the final verdict")
    args = parser.parse_args(argv)
    with open(args.report, "r", encoding="utf-8") as handle:
        report = json.load(handle)

    if args.self_test:
        code = self_test(report)
        if code != 0:
            return code

    result = Validator(report).run(expect_pause_ms=args.expect_pause_ms, require_long=args.require_long)
    if not args.quiet:
        for line in result.lines:
            print(line)
    if result.errors:
        print(f"check: FAILED ({len(result.errors)} errors) for {args.report}", file=sys.stderr)
        for error in result.errors:
            print("  " + error, file=sys.stderr)
        return 1
    print(f"check: {len(result.lines)} checks passed for {args.report}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
