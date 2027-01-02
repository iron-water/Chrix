#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Validate the JSON report produced by chrix-memory-probe (P0-07 E3 / P3-03 E3').

Exit code 0 = all structural and sanity checks passed.
"""
from __future__ import annotations

import argparse
import json
import sys

MIB = 1024 * 1024
GIB = 1024 * MIB


class Checker:
    def __init__(self) -> None:
        self.failures: list[str] = []
        self.notes: list[str] = []

    def check(self, cond: bool, message: str) -> None:
        if not cond:
            self.failures.append(message)

    def note(self, message: str) -> None:
        self.notes.append(message)


def is_int(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def check_envelope(c: Checker, report: dict, preset: str) -> None:
    c.check(report.get("tool") == "chrix-memory-probe", "tool name")
    c.check(isinstance(report.get("generatedAtUtc"), str), "generatedAtUtc present")
    if preset == "selftest":
        return
    c.check(report.get("schema") in ("chrix.memory.e3.v1", "chrix.memory.capabilities.v1"), "schema")
    c.check(isinstance(report.get("host"), dict), "host section")
    whp = report.get("whp")
    c.check(isinstance(whp, dict), "whp section")
    if isinstance(whp, dict):
        c.check(isinstance(whp.get("missing"), list), "whp.missing is a list")
        if report.get("backend") == "host-only" and report.get("fallbackReason") == "whp-unavailable":
            c.check(len(whp.get("missing", [])) > 0, "host-only fallback must list missing WHP capabilities")
        if whp.get("available") is True:
            probe = whp.get("guestWriteProbe", {})
            c.check(probe.get("ran") is True, "guest write probe ran on a WHP host")
            c.check(probe.get("privateWriteVisible") is True, "guest write visible in private page")
            c.check(probe.get("privateDirtyBit") is True, "guest write sets dirty bitmap bit")


def check_selftest(c: Checker, report: dict) -> None:
    st = report.get("selftest")
    c.check(isinstance(st, dict), "selftest section")
    if not isinstance(st, dict):
        return
    c.check(st.get("passed") is True, "selftest.passed")
    checks = st.get("checks", [])
    c.check(isinstance(checks, list) and len(checks) >= 8, "selftest has >= 8 checks")
    for item in checks:
        if not isinstance(item, dict) or item.get("ok") is not True:
            c.check(False, f"selftest check failed: {item.get('name') if isinstance(item, dict) else item}")


def check_host_only(c: Checker, report: dict) -> None:
    ho = report.get("hostOnlyCheck")
    if ho is None:
        return
    c.check(isinstance(ho, dict), "hostOnlyCheck section")
    if not isinstance(ho, dict):
        return
    c.check(ho.get("ok") is True, "hostOnlyCheck.ok")
    c.check(ho.get("baselineIsolated") is True, "hostOnlyCheck CoW isolation")
    c.check(ho.get("mappedBytes", 0) > 0, "hostOnlyCheck mapped bytes")
    c.check(abs(ho.get("processPrivateDeltaBytes", 0)) <= 32 * MIB,
            f"hostOnlyCheck process private residual too large: {ho.get('processPrivateDeltaBytes')}")
    c.check(ho.get("handlesAfter", 0) <= ho.get("handlesBefore", 0) + 4, "hostOnlyCheck handle leak")


def check_e3(c: Checker, report: dict, expect_stop: bool) -> None:
    e3 = report.get("e3")
    c.check(isinstance(e3, dict), "e3 section")
    if not isinstance(e3, dict):
        return
    cfg = report.get("config", {})
    levels = e3.get("levels", [])
    c.check(isinstance(levels, list) and len(levels) == len(cfg.get("levels", [])),
            "e3.levels covers the configured levels")
    statuses = [lv.get("status") for lv in levels if isinstance(lv, dict)]
    guard = e3.get('stopLoss', {})
    stopped_seen = guard.get('triggered') is True and guard.get('atMachines') == 0
    if stopped_seen:
        checks = guard.get('checkpoints', [])
        c.check(bool(checks) and checks[0].get('phase') == 'baseline-precheck' and checks[0].get('allowed') is False,
                'a skipped baseline needs a rejected pre-allocation check')
        c.check(e3.get('baseline', {}).get('ok') is False, 'a rejected baseline cannot be usable')
    for lv in levels:
        if not isinstance(lv, dict):
            c.check(False, "level entry is an object")
            continue
        machines = lv.get("machines")
        status = lv.get("status")
        if stopped_seen:
            c.check(status == "skipped", f"level {machines} after stop-loss must be skipped, got {status}")
            continue
        if status in ("stopped", "failed"):
            stopped_seen = True
            c.check(isinstance(lv.get("stopReason"), str) and lv["stopReason"] != "none",
                    f"level {machines} stopReason present")
            continue
        c.check(status == "completed", f"level {machines} status completed, got {status}")
        if status != "completed":
            continue
        created = lv.get("created")
        c.check(created == machines, f"level {machines} created {created}")
        mp = lv.get("map", {}).get("perVm", {})
        c.check(mp.get("mapViewCalls", 0) > 0, f"level {machines} mapViewCalls > 0")
        c.check(mp.get("mappedBytes", 0) > 0, f"level {machines} mappedBytes > 0")
        mem = lv.get("memory", {})
        mapped_total = lv.get("map", {}).get("totals", {}).get("mappedBytes", 0)
        private_map = mem.get("processPrivateDeltaMapBytes", 0)
        c.check(private_map >= int(mapped_total * 0.98),
                f"level {machines} private commit after map ({private_map}) should cover mapped bytes ({mapped_total})")
        residual = mem.get("processPrivateResidualAfterReclaimBytes", 0)
        c.check(abs(residual) <= 32 * MIB,
                f"level {machines} process private residual after reclaim too large: {residual}")
        rec = lv.get("reclaim", {})
        c.check(rec.get("handlesAfter", 0) <= rec.get("handlesBefore", 0) + 4,
                f"level {machines} handle count leak: {rec.get('handlesBefore')} -> {rec.get('handlesAfter')}")
        wr = lv.get("write", {})
        if wr.get("pagesTouched", 0) > 0:
            c.check(wr.get("faultMs", {}).get("count", 0) > 0, f"level {machines} fault samples present")
            c.check(wr.get("dirtiedBytes") == wr.get("pagesTouched", 0) * 4096,
                    f"level {machines} dirtiedBytes matches pagesTouched")
        c.check(wr.get("holePagesCommitted", 0) == created * cfg.get("holePagesPerVm", 0) or
                cfg.get("holePagesPerVm", 0) == 0,
                f"level {machines} hole pages committed")
        q = lv.get("query", {})
        if e3.get("backend") == "whp":
            db = q.get("dirtyBitmap", {})
            c.check(db.get("firstPassHr") == "0x00000000", f"level {machines} dirty bitmap query succeeded")
            counters = q.get("whpMemoryCounters", {})
            c.check(counters.get("mapped4KPages", 0) + counters.get("mapped2MPages", 0) * 512 +
                    counters.get("mapped1GPages", 0) * 262144 >= int(mapped_total / 4096),
                    f"level {machines} WHP memory counters cover the mapped GPA")
        vq = q.get("virtualQueryFirstVm", {})
        if vq:
            c.check(vq.get("copyOnWriteBytes", 0) > 0,
                    f"level {machines} VirtualQuery reports CoW view bytes")

    sl = e3.get("stopLoss", {})
    c.check(isinstance(sl.get("triggered"), bool), "e3.stopLoss.triggered is a bool")
    c.check(isinstance(sl.get("checkpoints"), list) and len(sl.get("checkpoints", [])) > 0,
            "e3.stopLoss.checkpoints present")
    c.check(isinstance(sl.get("projection"), list), "e3.stopLoss.projection present")
    if sl.get("triggered"):
        c.check(sl.get("reason") not in (None, "", "none"), "e3.stopLoss.reason present when triggered")
        c.check(is_int(sl.get("atMachines")), "e3.stopLoss.atMachines present when triggered")
    if expect_stop:
        c.check(sl.get("triggered") is True, "stop-check expects stopLoss.triggered == true")

    # Projection sanity: full-density 4 GiB per machine cannot fit a 4 GiB budget.
    for p in sl.get("projection", []):
        if not isinstance(p, dict):
            continue
        c.check(p.get("fullWriteBytes") == p.get("machines", 0) * e3.get("vmBytes", 0),
                "projection fullWriteBytes = machines * vmBytes")
        c.check(isinstance(p.get("fitsFullWriteWithinPolicy"), bool), "projection fit flag")


def check_e3prime(c: Checker, report: dict) -> None:
    ep = report.get("e3prime")
    if ep is None:
        return
    c.check(isinstance(ep, dict), "e3prime section")
    if not isinstance(ep, dict):
        return
    cfg = report.get("config", {})
    depths = ep.get("depths", [])
    c.check(isinstance(depths, list) and len(depths) == len(cfg.get("e3pGenerations", [])),
            "e3prime.depths covers configured generations")
    completed = 0
    for d in depths:
        if not isinstance(d, dict):
            c.check(False, "e3prime depth entry is an object")
            continue
        status = d.get("status")
        gens = d.get("generations")
        if status != "completed":
            c.check(status in ("stopped", "failed", "skipped"), f"e3prime depth {gens} status")
            continue
        completed += 1
        mp = d.get("map", {})
        c.check(mp.get("runs", 0) > 0, f"e3prime depth {gens} runs > 0")
        c.check(mp.get("mapViewCalls", 0) == mp.get("mappedRuns", 0),
                f"e3prime depth {gens} every mapped run is a MapViewOfFile3 call")
        c.check(mp.get("mappedBytes", 0) == d.get("liveBytes", 0),
                f"e3prime depth {gens} mappedBytes == liveBytes")
        c.check(mp.get("totalMs", 0) > 0, f"e3prime depth {gens} mapping time recorded")
        fl = d.get("flatten", {})
        if cfg.get("e3pFlatten", True):
            c.check(fl.get("ran") is True, f"e3prime depth {gens} flatten was requested but did not run")
            if "packedGenerationBytes" in d:
                c.check(d['liveBytes'] <= d['packedGenerationBytes'] <= d['unpackedGenerationBytes'],
                        f"e3prime depth {gens} backing coverage")
                c.check(fl.get('verifyChunks') == d.get('liveChunks'), f"e3prime depth {gens} unchecked chunks")
                c.check(d.get('flattenSectionBytes') == ep.get('vmBytes'), f"e3prime depth {gens} flat commit coverage")
            c.check(fl.get("bytesCopied", 0) == d.get("liveBytes", 0),
                    f"e3prime depth {gens} flatten copied all live bytes")
            c.check(fl.get("verifyPatternMismatches", 1) == 0,
                    f"e3prime depth {gens} flatten pattern mismatches")
            c.check(fl.get("verifyPageMismatches", 1) == 0,
                    f"e3prime depth {gens} flatten page mismatches")
            c.check(fl.get("flattenMiBps", 0) > 0, f"e3prime depth {gens} flatten throughput recorded")
        mem = d.get("memory", {})
        residual = mem.get("processPrivateResidualAfterReclaimBytes", 0)
        c.check(abs(residual) <= 64 * MIB, f"e3prime depth {gens} private residual too large: {residual}")
        rec = d.get("reclaim", {})
        c.check(rec.get("handlesAfter", 0) <= rec.get("handlesBefore", 0) + 4,
                f"e3prime depth {gens} handle leak")
        whp = d.get("whp", {})
        if ep.get("backend") == "whp":
            c.check(whp.get("mapFailures", 0) == 0, f"e3prime depth {gens} WHP map failures")
            c.check(whp.get("mapCalls", 0) > 0, f"e3prime depth {gens} WHP map calls")
            cnt = whp.get("memoryCounters", {})
            c.check(cnt.get("hr") == "0x00000000", f"e3prime depth {gens} partition counters")
    c.check(completed >= 1 or ep.get("stopLoss", {}).get("triggered") is True,
            "e3prime has at least one completed depth unless stop-loss triggered early")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--preset", default="smoke")
    ap.add_argument("--report", required=True)
    ap.add_argument("--expect-stop", action="store_true")
    args = ap.parse_args()

    with open(args.report, "r", encoding="utf-8") as f:
        report = json.load(f)

    c = Checker()
    check_envelope(c, report, args.preset)
    if args.preset == "selftest":
        check_selftest(c, report)
    elif args.preset == "capabilities":
        c.check(isinstance(report.get("whp"), dict), "whp section")
    else:
        check_host_only(c, report)
        check_e3(c, report, args.expect_stop)
        if args.preset == "full":
            check_e3prime(c, report)
        elif args.preset == "smoke":
            check_e3prime(c, report)
        if args.expect_stop:
            e3 = report.get("e3", {})
            c.check(e3.get("stopLoss", {}).get("triggered") is True, "expected a triggered stop-loss")

    for n in c.notes:
        print(f"note: {n}")
    if c.failures:
        print(f"FAILED ({len(c.failures)}):", file=sys.stderr)
        for f in c.failures[:40]:
            print(f"  - {f}", file=sys.stderr)
        return 1
    print(f"check_report: OK ({args.preset})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
