# SPDX-License-Identifier: GPL-2.0-or-later
"""Unit tests for tests/perf-matrix/w3_offline_compare.py (no guest, no WSL, no load).

Synthetic reports/boot logs exercise the identity, layered-data and paired-gap
logic.  The end-to-end tests drive a tiny fake ``native-ubuntu.py`` stand-in
through the real subprocess path so the orchestration (argv, shared
CHRIX_JITCACHE_DIR, warmup/pair order, report discovery) is exercised without
booting anything.
"""
import contextlib
import hashlib
import io
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import w3_offline_compare as cmp  # noqa: E402

TAGS = {"off": "1111111111111111", "on": "2222222222222222"}
MARKERS = ["LOCKED-NPM-BEGIN", "LOCKED-NPM-END", "CHRIX-REGISTRY-SMOKE=42",
           "LOCKED-NATIVE-SOFTWARE-PASS", "CHRIX-AMD64-JOB-EXIT=37"]


def make_telemetry(*, total=1_000_000, aot=900_000, dynjit=None, block=0, il=0, arm="off"):
    if dynjit is None:
        dynjit = aot if arm == "off" else aot // 2
    one = total - aot - block
    execution = {
        "instructionCounts": {"total": total, "aot": aot, "dynjit": dynjit,
                              "block": block, "il": il, "one": one},
        "exitReasonCounts": {"smc": 3, "markcode": 0, "fallback": 5, "fault": 10,
                             "syscall": 100, "budget": 20},
        "aotSyncContext": 7,
        "managedReturns": 11,
        "smcByPage": {"total": 3, "pageCount": 1, "pages": {"0x1000": 3}},
    }
    x64 = {"steps": total, "aot": aot, "block": block, "il": il, "dynSteps": dynjit,
           "aotEntries": 1234, "dynComp": 5, "dynKB": 100, "dynFlush": 0}
    return {
        "devices": {"rc": 0, "cpus": 1, "retired": total, "compiled": aot, "aotSteps": aot,
                    "aotCoveragePct": 90.0, "compiledCoveragePct": 90.0, "mathSteps": 12,
                    "handoffs": 34, "mmio": 56},
        "workerStats": {"totalMs": 100.0, "runMs": 50.0},
        "x64Stats": x64,
        "execution": execution,
        "brokerLine": "appContainer=true capabilities=0 exit=0",
    }


def make_report(metric=20.0, *, arm="off", cpus=1, total=1_000_000, aot=900_000,
                dynjit=None, block=0, il=0, passed=True, worker_exit=0,
                job_sha="a" * 64, manifest_sha="b" * 64, shim_sha="c" * 64,
                kernel_sha="d" * 64, boot_sha="9" * 64, requested=None,
                telemetry_errors=None, mode="jit", devices_rc=0, machine=62,
                aot_flag=True, aot_steps=None, metric_override=None):
    if metric_override is not None:
        metric = metric_override
    telemetry = make_telemetry(total=total, aot=aot, dynjit=dynjit, block=block, il=il, arm=arm)
    telemetry["devices"]["cpus"] = cpus
    report = {
        "passed": passed,
        "cpus": cpus,
        "ramMiB": 768,
        "telemetry": telemetry,
        "telemetryErrors": list(telemetry_errors or []),
        "bundleSha256": None,
        "sha256": {
            "job.cpio": job_sha,
            "manifest.json": manifest_sha,
            "chrix-device-shim.dll": shim_sha,
            "chrix-kernel.dll": kernel_sha,
            "boot.log": boot_sha,
        },
        "requested": list(MARKERS if requested is None else requested),
        "installHostSeconds": metric,
        "elapsedSec": 10.0,
        "workerExit": worker_exit,
        "devices": {
            "rc": devices_rc, "machine": machine, "cpus": cpus, "mode": mode,
            "largePages": False, "retired": total, "compiled": aot, "aot": aot_flag,
            "aotSteps": aot if aot_steps is None else aot_steps, "hostMath": True,
            "mathSteps": 12, "handoffs": 34, "mmio": 56, "devices": [],
        },
        "memoryStress": None,
    }
    return report


def make_boot_log(arm, prepare="hit_cache", cpus=1):
    tag = TAGS[arm]
    return "\n".join([
        f"[jitcache] cpus={cpus} attach=0 tag=0000000000000000 ro=0 miss=1 stats=1 ok=0 size=0 "
        "version=0 build=0 identity=0 layout=0 key_miss=0 record=0 materialize=0 hit=7",
        f'[devices] {{"rc":0,"machine":62,"cpus":{cpus},"mode":"jit"}}',
        f"[jitcache] vcpus={cpus} aot={tag} tag={tag} prepare={prepare} commit=write_ok "
        "carried=100 compiled=0 compileRejected=0 discarded=0",
    ]) + "\n"


def make_runtime(root, arm, *, dll_bytes=None, build_id=None, mode=None, pages=None,
                 functions=None, entries=None, worker=b"worker-bytes", shim=b"shim-bytes",
                 kernel=b"kernel-bytes", exe=b"exe-bytes", write_sidecar=True):
    root = Path(root)
    worker_dir = root / "worker"
    x64 = root / "x64"
    worker_dir.mkdir(parents=True, exist_ok=True)
    x64.mkdir(parents=True, exist_ok=True)
    if dll_bytes is None:
        dll_bytes = b"off-dll-bytes" if arm == "off" else b"on-dll-bytes"
    if mode is None:
        mode = "dynjit-only" if arm == "off" else "hybrid-aot-dynjit"
    if pages is None:
        pages = 0 if arm == "off" else 12
    if functions is None:
        functions = 0 if arm == "off" else 3
    if entries is None:
        entries = 0 if arm == "off" else 5
    if build_id is None:
        build_id = "0" * 15 + ("1" if arm == "off" else "2")
    sidecar = {
        "mode": mode, "pages": pages, "functions": functions, "entries": entries,
        "buildId": build_id, "dllSha256": hashlib.sha256(dll_bytes).hexdigest(),
        "dllBytes": len(dll_bytes), "ruleAbi": 1, "compilerVersion": 10,
        "incdecJcc": True, "aluJcc": True, "singlePage": True, "ruleStats": True,
    }
    (worker_dir / "Chrix.Worker.dll").write_bytes(worker)
    (worker_dir / "Chrix.Worker.exe").write_bytes(exe)
    (worker_dir / "Chrix.Worker.deps.json").write_bytes(b"{}")
    (worker_dir / "Chrix.Worker.runtimeconfig.json").write_bytes(b"{}")
    (worker_dir / "chrix-device-shim.dll").write_bytes(shim)
    (worker_dir / "chrix-aot.dll").write_bytes(dll_bytes)
    (worker_dir / "chrix-aot.json").write_text(json.dumps(sidecar), encoding="utf-8")
    (x64 / "chrix-kernel.dll").write_bytes(kernel)
    (x64 / "chrix-aot.dll").write_bytes(dll_bytes)
    (x64 / "chrix-aot.json").write_text(json.dumps(sidecar), encoding="utf-8")
    if write_sidecar is False:
        (worker_dir / "chrix-aot.json").unlink()
    return worker_dir


def make_cfg(tmpdir, *, pairs=2, warmups=1, allowed_gap=0.05, min_pairs=1, cpus=1):
    tmpdir = Path(tmpdir)
    return {
        "out": str(tmpdir / "out"),
        "cacheDir": str(tmpdir / "cache"),
        "runtimes": {"off": str(tmpdir / "off" / "worker"), "on": str(tmpdir / "on" / "worker")},
        "cli": str(tmpdir / "chrix.exe"),
        "assets": str(tmpdir / "assets"),
        "assetPin": "",
        "cpus": cpus,
        "seconds": 700,
        "pairs": pairs,
        "warmups": warmups,
        "minPairs": min_pairs,
        "allowedGap": allowed_gap,
        "reuse": False,
    }


def record_for(cfg, step, report, boot_log, returncode=0, create_cache=True):
    cache = Path(cfg["cacheDir"])
    if create_cache:
        cache.mkdir(parents=True, exist_ok=True)
        (cache / f"{TAGS[step['arm']]}-1.bin").write_bytes(b"blob")
    run_dir = Path(cfg["out"]) / "runs" / step["name"]
    return cmp.summarize_run(cfg, step, run_dir, report, boot_log, returncode, False,
                             ["fake"], None)


def build_evidence(tmpdir, *, pairs=2, warmups=1, allowed_gap=0.05, min_pairs=1,
                   off_metrics=(20.4, 20.0), on_metrics=(20.0, 19.6),
                   off_reports=None, on_reports=None, warmup_boot=None):
    tmpdir = Path(tmpdir)
    cfg = make_cfg(tmpdir, pairs=pairs, warmups=warmups, allowed_gap=allowed_gap,
                   min_pairs=min_pairs)
    off_runtime = make_runtime(tmpdir / "off", "off")
    on_runtime = make_runtime(tmpdir / "on", "on")
    arms = {"off": cmp.runtime_identity(off_runtime), "on": cmp.runtime_identity(on_runtime)}
    runs = []
    for index in range(warmups):
        order = ["off", "on"] if index % 2 == 0 else ["on", "off"]
        for position, arm in enumerate(order):
            step = {"arm": arm, "phase": "warmup", "pair": None, "position": position,
                    "order": list(order), "name": f"warmup{index + 1:02d}-{arm}"}
            report = make_report(30.0, arm=arm)
            boot = make_boot_log(arm, "cold_no_cache")
            if warmup_boot and arm in warmup_boot:
                boot = warmup_boot[arm]
            runs.append(record_for(cfg, step, report, boot))
    for pair in range(1, pairs + 1):
        order = ["off", "on"] if pair % 2 == 1 else ["on", "off"]
        for position, arm in enumerate(order):
            step = {"arm": arm, "phase": "pair", "pair": pair, "position": position,
                    "order": list(order), "name": f"pair{pair:02d}-{arm}"}
            metrics = off_metrics if arm == "off" else on_metrics
            metric = metrics[pair - 1] if pair - 1 < len(metrics) else metrics[-1]
            overrides = (off_reports if arm == "off" else on_reports) or {}
            report = make_report(metric, arm=arm, **overrides.get(pair, {}))
            boot = make_boot_log(arm, "hit_cache")
            runs.append(record_for(cfg, step, report, boot))
    return {"schema": 1, "kind": cmp.KIND, "config": cfg, "arms": arms, "runs": runs}


def pair_record(number, order, off_ms, on_ms):
    return {"pair": number, "order": list(order),
            "off": {"ok": True, "ms": off_ms}, "on": {"ok": True, "ms": on_ms}}


class RunnerContract(unittest.TestCase):
    def test_runner_is_the_existing_locked_npm_runner_and_accepts_our_flags(self):
        self.assertEqual(cmp.RUNNER, cmp.ROOT / "tests" / "software" / "native-ubuntu.py")
        self.assertTrue(cmp.RUNNER.is_file(), cmp.RUNNER)
        text = cmp.RUNNER.read_text(encoding="utf-8")
        for name in ("cli", "runtime", "assets", "out"):
            self.assertIn(f"'{name}'", text, name)
        for flag in ("--asset-pin", "--mode", "--locked", "--execution-stats",
                     "--cpus", "--seconds"):
            self.assertIn(flag, text, flag)

    def test_runner_command_matches_existing_runner_cli(self):
        cli = Path("C:/rt/chrix.exe")
        runtime = Path("C:/rt/worker")
        assets = Path("C:/assets")
        out_dir = Path("C:/out/runs/pair01-off")
        cmd = cmp.build_runner_command(cmp.RUNNER, cli, runtime, assets,
                                       "ab" * 32, 1, 700, out_dir)
        self.assertEqual(cmd[0], sys.executable)
        self.assertEqual(cmd[1:4], ["-B", "-u", str(cmp.RUNNER)])
        self.assertIn("--cli", cmd)
        self.assertEqual(cmd[cmd.index("--cli") + 1], str(cli))
        self.assertEqual(cmd[cmd.index("--runtime") + 1], str(runtime))
        self.assertEqual(cmd[cmd.index("--assets") + 1], str(assets))
        self.assertEqual(cmd[cmd.index("--asset-pin") + 1], "ab" * 32)
        self.assertEqual(cmd[cmd.index("--mode") + 1], "jit")
        self.assertIn("--locked", cmd)
        self.assertIn("--execution-stats", cmd)
        self.assertEqual(cmd[cmd.index("--cpus") + 1], "1")
        self.assertEqual(cmd[cmd.index("--seconds") + 1], "700")
        self.assertEqual(cmd[cmd.index("--out") + 1], str(out_dir))
        # No asset pin -> flag omitted, everything else unchanged.
        bare = cmp.build_runner_command(cmp.RUNNER, "cli", "rt", "assets", "", 2, 30, "out")
        self.assertNotIn("--asset-pin", bare)
        self.assertEqual(bare[bare.index("--cpus") + 1], "2")

    def test_runner_env_sets_shared_jitcache_and_strips_inherited_chrix(self):
        base = {"PATH": "p", "CHRIX_NO_JITCACHE": "1", "CHRIX_NO_DYNJIT": "1",
                "CHRIX_DEV_CMDLINE": "chrix.x64-noaot=1", "CHRIX_HOME": "old",
                "SYSTEMROOT": "C:/Windows"}
        env = cmp.build_runner_env(base, "C:/cache", 4)
        self.assertEqual(env["CHRIX_JITCACHE_DIR"], "C:/cache")
        self.assertEqual(env["CHRIX_JITCACHE_VCPUS"], "4")
        self.assertEqual(env["PATH"], "p")
        self.assertEqual(env["SYSTEMROOT"], "C:/Windows")
        for key in ("CHRIX_NO_JITCACHE", "CHRIX_NO_DYNJIT", "CHRIX_DEV_CMDLINE", "CHRIX_HOME"):
            self.assertNotIn(key, env)

    def test_plan_runs_warmups_first_then_alternating_pairs(self):
        plan = cmp.plan_runs(pairs=3, warmups=2)
        names = [step["name"] for step in plan]
        self.assertEqual(names[:4], ["warmup01-off", "warmup01-on",
                                     "warmup02-on", "warmup02-off"])
        pairs = [step for step in plan if step["phase"] == "pair"]
        pair_orders = {step["pair"]: step["order"] for step in pairs}
        self.assertEqual(pair_orders, {1: ["off", "on"], 2: ["on", "off"],
                                       3: ["off", "on"]})
        self.assertEqual([step["name"] for step in pairs],
                         ["pair01-off", "pair01-on", "pair02-on", "pair02-off",
                          "pair03-off", "pair03-on"])


class RuntimeIdentity(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="w3-identity-"))

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_off_and_on_sidecars_classify_correctly(self):
        off = cmp.runtime_identity(make_runtime(self.tmp / "off", "off"))
        on = cmp.runtime_identity(make_runtime(self.tmp / "on", "on"))
        self.assertEqual(off["offlineAot"], "off")
        self.assertTrue(off["valid"], off["reasons"])
        self.assertEqual(on["offlineAot"], "on")
        self.assertTrue(on["valid"], on["reasons"])
        self.assertEqual(off["aot"]["pages"], 0)
        self.assertGreater(on["aot"]["pages"], 0)
        self.assertEqual(cmp.classify_offline_aot(None), "unknown")
        self.assertEqual(cmp.classify_offline_aot({"mode": "dynjit-only", "pages": 3,
                                                   "functions": 0, "entries": 0}), "unknown")
        self.assertEqual(cmp.classify_offline_aot({"mode": "hybrid-aot-dynjit", "pages": 0,
                                                   "functions": 0, "entries": 0}), "unknown")

    def test_identity_rejects_sidecar_sha_mismatch_missing_engine_and_x64_copy(self):
        worker = make_runtime(self.tmp / "off", "off")
        sidecar_path = worker / "chrix-aot.json"
        sidecar = json.loads(sidecar_path.read_text(encoding="utf-8"))
        sidecar["dllSha256"] = "f" * 64
        sidecar_path.write_text(json.dumps(sidecar), encoding="utf-8")
        identity = cmp.runtime_identity(worker)
        self.assertFalse(identity["valid"])
        self.assertIn("aot_dll_sha_mismatch", identity["reasons"])

        worker = make_runtime(self.tmp / "on", "on")
        (worker.parent / "x64" / "chrix-kernel.dll").unlink()
        identity = cmp.runtime_identity(worker)
        self.assertIn("engine_file_missing:x64/chrix-kernel.dll", identity["reasons"])

        worker = make_runtime(self.tmp / "on2", "on")
        (worker.parent / "x64" / "chrix-aot.dll").write_bytes(b"different")
        identity = cmp.runtime_identity(worker)
        self.assertIn("aot_dll_x64_copy_mismatch", identity["reasons"])

    def test_arm_checks_require_off_on_semantics_and_shared_engine(self):
        off = cmp.runtime_identity(make_runtime(self.tmp / "off", "off"))
        on = cmp.runtime_identity(make_runtime(self.tmp / "on", "on"))
        checks = cmp.arm_checks({"off": off, "on": on})
        self.assertTrue(all(check["ok"] for check in checks.values()),
                        {name: check["reasons"] for name, check in checks.items()})

        # Same DLL on both arms is not a toggle.
        worker = make_runtime(self.tmp / "off-same", "off",
                              dll_bytes=b"on-dll-bytes")
        same = cmp.runtime_identity(worker)
        checks = cmp.arm_checks({"off": same, "on": on})
        self.assertIn("aot_dll_identical", checks["arms.shared_engine"]["reasons"])

        # A different engine build cannot be compared.
        worker = make_runtime(self.tmp / "off-engine", "off", worker=b"other-worker")
        other = cmp.runtime_identity(worker)
        checks = cmp.arm_checks({"off": other, "on": on})
        self.assertIn("engine_differs:worker/Chrix.Worker.dll",
                      checks["arms.shared_engine"]["reasons"])

        # An "off" arm with offline pages is rejected (it classifies as on).
        worker = make_runtime(self.tmp / "off-pages", "off", mode="hybrid-aot-dynjit",
                              pages=4, functions=2, entries=2)
        bad = cmp.runtime_identity(worker)
        self.assertEqual(bad["offlineAot"], "on")
        checks = cmp.arm_checks({"off": bad, "on": on})
        self.assertFalse(checks["arms.off"]["ok"])
        self.assertIn("offline_aot_not_off:on", checks["arms.off"]["reasons"])

    def test_stage_runtime_replaces_dll_without_touching_base(self):
        base_worker = make_runtime(self.tmp / "base", "off", dll_bytes=b"base-dll")
        (base_worker / "aot.path").write_text("C:/elsewhere/chrix-aot.dll", encoding="utf-8")
        new_dll = self.tmp / "new" / "chrix-aot.dll"
        new_dll.parent.mkdir(parents=True)
        new_dll.write_bytes(b"new-dll-bytes")
        sidecar = {"mode": "hybrid-aot-dynjit", "pages": 9, "functions": 2, "entries": 3,
                   "buildId": "b" * 16,
                   "dllSha256": hashlib.sha256(b"new-dll-bytes").hexdigest(),
                   "dllBytes": len(b"new-dll-bytes")}
        new_dll.with_suffix(".json").write_text(json.dumps(sidecar), encoding="utf-8")
        staged = cmp.stage_runtime(base_worker, new_dll, self.tmp / "stage" / "on")
        self.assertEqual(staged, self.tmp / "stage" / "on" / "worker")
        self.assertEqual((staged / "chrix-aot.dll").read_bytes(), b"new-dll-bytes")
        self.assertEqual(json.loads((staged / "chrix-aot.json").read_text())["pages"], 9)
        self.assertFalse((staged / "aot.path").exists())
        self.assertTrue((staged / "Chrix.Worker.dll").is_file())
        self.assertTrue((staged.parent / "x64" / "chrix-kernel.dll").is_file())
        for runtime in [staged, base_worker]:
            self.assertEqual((runtime / 'Chrix.Worker.dll').stat().st_nlink, 1)
            self.assertEqual((runtime.parent / 'x64' / 'chrix-kernel.dll').stat().st_nlink, 1)
        # The base runtime keeps its own DLL bytes.
        self.assertEqual((base_worker / "chrix-aot.dll").read_bytes(), b"base-dll")
        self.assertTrue((base_worker / "aot.path").exists())
        identity = cmp.runtime_identity(staged)
        self.assertEqual(identity["offlineAot"], "on")
        self.assertTrue(identity["valid"], identity["reasons"])


class ReportValidation(unittest.TestCase):
    def test_good_report_is_valid_and_mutations_are_rejected(self):
        self.assertEqual(cmp.validate_report(make_report(), 1), [])
        self.assertIn("report_not_passed",
                      cmp.validate_report(make_report(passed=False), 1))
        self.assertIn("npm_metric_missing",
                      cmp.validate_report(make_report(metric_override=None) | {"installHostSeconds": None}, 1))
        self.assertIn("telemetry_errors:bad",
                      cmp.validate_report(make_report(telemetry_errors=["bad"]), 1))
        self.assertIn("locked_markers_mismatch",
                      cmp.validate_report(make_report(requested=["LOCKED-NPM-BEGIN"]), 1))
        self.assertIn("devices_mode_not_jit",
                      cmp.validate_report(make_report(mode="interp"), 1))
        self.assertIn("devices_aot_steps_missing",
                      cmp.validate_report(make_report(aot_steps=0), 1))
        bad_sha = make_report()
        bad_sha["sha256"].pop("manifest.json")
        self.assertIn("sha256_missing:manifest.json", cmp.validate_report(bad_sha, 1))
        bad_telemetry = make_report()
        bad_telemetry["telemetry"]["execution"]["instructionCounts"]["one"] += 1
        self.assertTrue(any(reason.startswith("telemetry_instruction_counts_sum_mismatch")
                            for reason in cmp.validate_report(bad_telemetry, 1)))
        self.assertIn("report_cpus_mismatch", cmp.validate_report(make_report(), 2))

    def test_result_identity_ignores_boot_log_and_metric_but_tracks_workload(self):
        left = make_report(20.0, boot_sha="1" * 64)
        right = make_report(25.0, boot_sha="2" * 64)
        _, left_sha = cmp.result_identity(left)
        _, right_sha = cmp.result_identity(right)
        self.assertEqual(left_sha, right_sha)
        changed = make_report(20.0, job_sha="e" * 64)
        _, changed_sha = cmp.result_identity(changed)
        self.assertNotEqual(left_sha, changed_sha)
        changed = make_report(20.0, kernel_sha="e" * 64)
        self.assertNotEqual(left_sha, cmp.result_identity(changed)[1])

    def test_layer_data_and_arm_layer_checks(self):
        off_layers = cmp.layer_data(make_report(arm="off"))
        on_layers = cmp.layer_data(make_report(arm="on"))
        self.assertEqual(off_layers["offlineAot"], 0)
        self.assertGreater(on_layers["offlineAot"], 0)
        self.assertEqual(cmp.layer_reasons(off_layers, "off"), [])
        self.assertEqual(cmp.layer_reasons(on_layers, "on"), [])
        # Offline AOT layer present on the "off" arm is a contract violation.
        wrong_off = cmp.layer_data(make_report(arm="on"))
        self.assertIn("off_layer_offline_aot_nonzero", cmp.layer_reasons(wrong_off, "off"))
        # On arm without offline AOT steps is not evidence of the toggle.
        wrong_on = cmp.layer_data(make_report(arm="off"))
        self.assertIn("on_layer_offline_aot_zero", cmp.layer_reasons(wrong_on, "on"))
        # Off arm must not execute managed blocks/IL.
        blocked = cmp.layer_data(make_report(arm="off", total=1_000_000, aot=899_000,
                                             dynjit=899_000, block=1_000, il=0))
        self.assertIn("off_layer_block_nonzero", cmp.layer_reasons(blocked, "off"))
        self.assertEqual(cmp.layer_reasons({}, "off"), ["instruction_layers_missing"])


class JitcacheEvidence(unittest.TestCase):
    def test_parse_broker_and_worker_lines(self):
        log = make_boot_log("on", "hit_cache", cpus=4)
        evidence = cmp.jitcache_evidence(log)
        self.assertEqual(evidence["broker"]["prepare"], "hit_cache")
        self.assertEqual(evidence["broker"]["commit"], "write_ok")
        self.assertEqual(evidence["broker"]["tag"], TAGS["on"])
        self.assertEqual(evidence["broker"]["aot"], TAGS["on"])
        self.assertEqual(evidence["broker"]["vcpus"], 4)
        self.assertEqual(evidence["broker"]["compiled"], 0)
        self.assertEqual(evidence["worker"]["attach"], 0)
        self.assertEqual(evidence["worker"]["hit"], 7)
        self.assertEqual(evidence["lines"], 2)
        self.assertEqual(cmp.jitcache_evidence("no jitcache here")["broker"], {})

    def test_summarize_run_flags_warm_cache_miss_and_collects_cache_files(self):
        tmp = Path(tempfile.mkdtemp(prefix="w3-summary-"))
        try:
            cfg = make_cfg(tmp)
            step = {"arm": "on", "phase": "pair", "pair": 1, "position": 1,
                    "order": ["off", "on"], "name": "pair01-on"}
            cold = record_for(cfg, step, make_report(20.0, arm="on"),
                              make_boot_log("on", "cold_no_cache"))
            self.assertFalse(cold["valid"])
            self.assertIn("warm_cache_miss:cold_no_cache", cold["reasons"])
            warm = record_for(cfg, step, make_report(20.0, arm="on"),
                              make_boot_log("on", "hit_cache"))
            self.assertTrue(warm["valid"], warm["reasons"])
            self.assertEqual(warm["cacheFiles"], [f"{TAGS['on']}-1.bin"])
            self.assertEqual(warm["metric"], 20.0)
            self.assertEqual(warm["layers"]["offlineAot"], 450_000)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


class PairedStatistics(unittest.TestCase):
    def test_median_gap_gate_and_bootstrap(self):
        records = [pair_record(1, ("off", "on"), 20.0, 20.2),
                   pair_record(2, ("on", "off"), 19.6, 20.0),
                   pair_record(3, ("off", "on"), 20.0, 20.6)]
        stats = cmp.paired_statistics(records, 0.05, 1)
        ratios = [20.0 / 20.2, 19.6 / 20.0, 20.0 / 20.6]
        self.assertTrue(stats["eligible"])
        self.assertEqual(stats["validPairs"], 3)
        self.assertEqual(stats["invalidPairs"], [])
        self.assertAlmostEqual(stats["ratioMedian"], sorted(ratios)[1])
        self.assertAlmostEqual(stats["gap"], sorted(ratios)[1] - 1.0)
        self.assertTrue(stats["withinGap"])
        self.assertEqual(stats["orders"], ["off->on", "on->off"])
        self.assertTrue(stats["alternating"])
        lo, hi = stats["ratioCI95"]
        self.assertLessEqual(lo, stats["ratioMedian"])
        self.assertGreaterEqual(hi, stats["ratioMedian"])
        self.assertEqual(stats["bootstrap"], {"seed": 20261207, "resamples": 10001})
        self.assertAlmostEqual(stats["offMedianMs"], 20.0)
        self.assertAlmostEqual(stats["onMedianMs"], 20.2)
        self.assertEqual(cmp.pairing_reasons(stats, 1), [])
        # Only regressions can violate the gate, even at zero tolerance.
        self.assertTrue(cmp.paired_statistics(records, 0, 1)["withinGap"])

    def test_asymmetric_gate_and_seconds_to_ms(self):
        for off, on, expected in [(10, 20, True), (20, 10, False), (21, 20, True), (21.01, 20, False)]:
            stats = cmp.paired_statistics([pair_record(1, ('off', 'on'), off, on)], 0.05, 1)
            self.assertEqual(stats['withinGap'], expected)
        with tempfile.TemporaryDirectory() as tmp:
            result = cmp.evaluate(build_evidence(Path(tmp)))
            self.assertAlmostEqual(result['statistics']['offMedianMs'], 20200.0)
            self.assertAlmostEqual(result['statistics']['onMedianMs'], 19800.0)

    def test_single_pair_is_eligible_with_min_pairs_one(self):
        stats = cmp.paired_statistics([pair_record(1, ("off", "on"), 10.5, 10.0)], 0.05, 1)
        self.assertTrue(stats["eligible"])
        self.assertAlmostEqual(stats["ratioMedian"], 1.05)
        self.assertAlmostEqual(stats["ratioP95"], 1.05)
        self.assertEqual(stats["ratioCI95"], [1.05, 1.05])
        self.assertTrue(stats["withinGap"])
        self.assertFalse(cmp.paired_statistics(
            [pair_record(1, ("off", "on"), 10.5, 10.0)], 0.05, 2)["eligible"])

    def test_invalid_pair_is_retained_and_blocks_eligibility(self):
        records = [pair_record(1, ("off", "on"), 20.0, 20.2),
                   {"pair": 2, "order": ["on", "off"], "off": {"ok": True, "ms": 20.0},
                    "on": {"ok": False, "reasons": ["warm_cache_miss:cold_no_cache"]}},
                   pair_record(3, ("off", "on"), 20.0, 20.4)]
        stats = cmp.paired_statistics(records, 0.5, 1)
        self.assertFalse(stats["eligible"])
        self.assertEqual(stats["validPairs"], 2)
        self.assertEqual(len(stats["invalidPairs"]), 1)
        self.assertEqual(stats["invalidPairs"][0]["pair"], 2)
        self.assertIn("on_missing_or_invalid", stats["invalidPairs"][0]["reasons"])
        self.assertIsNone(stats["ratioMedian"])
        self.assertIsNone(stats["gap"])
        self.assertFalse(stats["withinGap"])
        reasons = cmp.pairing_reasons(stats, 1)
        self.assertTrue(any(reason.startswith("pair2:") for reason in reasons))
        self.assertIn("both_orders_missing", reasons)
        self.assertNotIn("order_not_alternating", reasons)

    def test_non_alternating_and_missing_side_orders(self):
        records = [pair_record(1, ("off", "on"), 20.0, 20.2),
                   pair_record(2, ("off", "on"), 20.0, 20.2)]
        stats = cmp.paired_statistics(records, 0.5, 1)
        self.assertFalse(stats["alternating"])
        self.assertFalse(stats["eligible"])
        self.assertIn("order_not_alternating", cmp.pairing_reasons(stats, 1))
        records = [pair_record(1, ("off", "on"), 20.0, 20.2),
                   pair_record(2, ("off", "on"), 20.0, 20.2),
                   pair_record(3, ("on", "off"), 20.0, 20.2)]
        stats = cmp.paired_statistics(records, 0.5, 1)
        self.assertEqual(stats["orders"], ["off->on", "on->off"])
        self.assertFalse(stats["eligible"])


class EvaluateEvidence(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="w3-eval-"))

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_full_evidence_passes_and_gap_is_reconfigurable(self):
        evidence = build_evidence(self.tmp)
        result = cmp.evaluate(evidence)
        self.assertTrue(result["passed"], result["reasons"])
        self.assertEqual(result["status"], "pass")
        self.assertTrue(all(check["ok"] for check in result["checks"].values()))
        self.assertTrue(result["identity"]["consistent"])
        self.assertIsNotNone(result["identity"]["digest"])
        self.assertEqual(result["statistics"]["validPairs"], 2)
        self.assertAlmostEqual(result["statistics"]["ratioMedian"],
                               (20.4 / 20.0 + 20.0 / 19.6) / 2)
        self.assertEqual(result["layers"]["off"]["offlineAot"], [0, 0])
        self.assertTrue(all(value > 0 for value in result["layers"]["on"]["offlineAot"]))
        tight = cmp.evaluate(evidence, allowed_gap=0.001)
        self.assertFalse(tight["passed"])
        self.assertFalse(tight["checks"]["gap"]["ok"])
        self.assertTrue(any("gap_exceeds_allowed" in reason for reason in tight["reasons"]))
        self.assertEqual(tight["status"], "fail")

    def test_warm_cache_check_requires_warmup_and_hit_cache(self):
        evidence = build_evidence(self.tmp)
        for record in evidence["runs"]:
            if record["phase"] == "pair" and record["arm"] == "on":
                record["jitcache"]["broker"]["prepare"] = "cold_no_cache"
                record["valid"] = False
                record["reasons"] = ["warm_cache_miss:cold_no_cache"]
                break
        result = cmp.evaluate(evidence)
        self.assertFalse(result["passed"])
        self.assertFalse(result["checks"]["warm_cache"]["ok"])
        self.assertTrue(any("warm_cache_miss" in reason
                            for reason in result["checks"]["warm_cache"]["reasons"]))
        self.assertFalse(result["checks"]["runs.valid"]["ok"])

        evidence = build_evidence(self.tmp / "no-warmup", warmups=0)
        result = cmp.evaluate(evidence)
        self.assertIn("warmup_missing:off", result["checks"]["warm_cache"]["reasons"])
        self.assertIn("warmup_missing:on", result["checks"]["warm_cache"]["reasons"])

    def test_result_identity_mismatch_is_rejected(self):
        evidence = build_evidence(self.tmp)
        for record in evidence["runs"]:
            if record["phase"] == "pair" and record["arm"] == "on" and record["pair"] == 2:
                record["identitySha256"] = "e" * 64
                break
        result = cmp.evaluate(evidence)
        self.assertFalse(result["passed"])
        self.assertFalse(result["checks"]["result_identity"]["ok"])
        self.assertTrue(any(reason.startswith("result_identity_mismatch")
                            for reason in result["checks"]["result_identity"]["reasons"]))

    def test_layer_contract_failures_are_surfaced(self):
        evidence = build_evidence(self.tmp, off_reports={1: {"block": 1000, "aot": 899_000,
                                                              "dynjit": 899_000}})
        result = cmp.evaluate(evidence)
        self.assertFalse(result["passed"])
        self.assertFalse(result["checks"]["layers"]["ok"])
        self.assertTrue(any("off_layer_block_nonzero" in reason
                            for reason in result["checks"]["layers"]["reasons"]))

        evidence = build_evidence(self.tmp / "on-zero", on_reports={1: {"aot": 900_000,
                                                                        "dynjit": 900_000}})
        result = cmp.evaluate(evidence)
        self.assertFalse(result["checks"]["layers"]["ok"])
        self.assertTrue(any("on_layer_offline_aot_zero" in reason
                            for reason in result["checks"]["layers"]["reasons"]))

    def test_arm_semantics_are_part_of_the_gate(self):
        evidence = build_evidence(self.tmp)
        evidence["arms"]["on"]["offlineAot"] = "off"
        result = cmp.evaluate(evidence)
        self.assertFalse(result["passed"])
        self.assertFalse(result["checks"]["arms.on"]["ok"])


FAKE_RUNNER_TEMPLATE = r'''# fake native-ubuntu.py stand-in for test_w3_offline_compare.py
import hashlib, json, os, sys
from pathlib import Path

TIMINGS = __TIMINGS__
TAGS = {"off": "1111111111111111", "on": "2222222222222222"}

args = sys.argv[1:]
def opt(name, default=None):
    return args[args.index(name) + 1] if name in args else default

out = Path(opt("--out"))
runtime = Path(opt("--runtime"))
cpus = int(opt("--cpus"))
sidecar = json.loads((runtime / "chrix-aot.json").read_text(encoding="utf-8"))
arm = "off" if sidecar.get("mode") == "dynjit-only" else "on"
tag = TAGS[arm]
run_name = out.name
prepare = "cold_no_cache" if run_name.startswith("warmup") else "hit_cache"
cache_dir = Path(os.environ["CHRIX_JITCACHE_DIR"])
cache_dir.mkdir(parents=True, exist_ok=True)
if prepare == "cold_no_cache":
    (cache_dir / (tag + "-1.bin")).write_bytes(b"fake-cache-blob")
out.mkdir(parents=True, exist_ok=True)
(out / "argv.json").write_text(json.dumps(args), encoding="utf-8")
(out / "env.json").write_text(json.dumps({k: v for k, v in os.environ.items()
                                          if k.startswith("CHRIX_")}), encoding="utf-8")
metric = float(TIMINGS[run_name])
if arm == "off":
    aot = 900000
    dynjit = 900000
else:
    aot = 800000
    dynjit = 300000
block = 0
total = aot + 5000
one = total - aot - block
execution = {
    "instructionCounts": {"total": total, "aot": aot, "dynjit": dynjit, "block": block,
                          "il": 0, "one": one},
    "exitReasonCounts": {"smc": 3, "markcode": 0, "fallback": 5, "fault": 10,
                         "syscall": 100, "budget": 20},
    "aotSyncContext": 7,
    "managedReturns": 11,
    "smcByPage": {"total": 3, "pageCount": 1, "pages": {"0x1000": 3}},
}
x64 = {"steps": total, "aot": aot, "block": block, "il": 0, "dynSteps": dynjit,
       "aotEntries": 1234, "dynComp": 5, "dynKB": 100, "dynFlush": 0}
telemetry = {
    "devices": {"rc": 0, "cpus": cpus, "retired": total, "compiled": aot, "aotSteps": aot,
                "aotCoveragePct": 99.0, "compiledCoveragePct": 99.0, "mathSteps": 12,
                "handoffs": 34, "mmio": 56},
    "workerStats": {"totalMs": 100.0, "runMs": 50.0},
    "x64Stats": x64,
    "execution": execution,
    "brokerLine": "appContainer=true capabilities=0 exit=0",
}
log = "\n".join([
    "[jitcache] cpus=%d attach=0 tag=0000000000000000 ro=0 miss=1 stats=1 ok=0 size=0 version=0 build=0 identity=0 layout=0 key_miss=0 record=0 materialize=0 hit=7" % cpus,
    '[devices] {"rc":0,"machine":62,"cpus":%d,"mode":"jit"}' % cpus,
    "[jitcache] vcpus=%d aot=%s tag=%s prepare=%s commit=write_ok carried=100 compiled=0 compileRejected=0 discarded=0" % (cpus, tag, tag, prepare),
]) + "\n"
report = {
    "passed": True, "cpus": cpus, "ramMiB": 768,
    "telemetry": telemetry, "telemetryErrors": [], "bundleSha256": None,
    "sha256": {
        "job.cpio": "a" * 64, "manifest.json": "b" * 64,
        "chrix-device-shim.dll": "c" * 64, "chrix-kernel.dll": "d" * 64,
        "boot.log": hashlib.sha256(log.encode()).hexdigest(),
    },
    "requested": ["LOCKED-NPM-BEGIN", "LOCKED-NPM-END", "CHRIX-REGISTRY-SMOKE=42",
                  "LOCKED-NATIVE-SOFTWARE-PASS", "CHRIX-AMD64-JOB-EXIT=37"],
    "installHostSeconds": metric, "elapsedSec": 10.0, "workerExit": 0,
    "devices": {"rc": 0, "machine": 62, "cpus": cpus, "mode": "jit", "largePages": False,
                "retired": total, "compiled": aot, "aot": True, "aotSteps": aot,
                "hostMath": True, "mathSteps": 12, "handoffs": 34, "mmio": 56,
                "devices": []},
    "memoryStress": None,
}
native = out / "native-fake"
native.mkdir(parents=True, exist_ok=True)
(native / "report.json").write_text(json.dumps(report), encoding="utf-8")
(native / "boot.log").write_text(log, encoding="utf-8")
sys.exit(0)
'''


class EndToEnd(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="w3-e2e-"))
        self.off_worker = make_runtime(self.tmp / "off", "off")
        self.on_worker = make_runtime(self.tmp / "on", "on")
        (self.tmp / "chrix.exe").write_bytes(b"fake-cli")
        assets = self.tmp / "assets"
        assets.mkdir()
        (assets / "manifest.json").write_text("{}", encoding="utf-8")
        (assets / "job.cpio").write_bytes(b"fake-cpio")
        timings = {
            "warmup01-off": 30.0, "warmup01-on": 30.0,
            "pair01-off": 20.4, "pair01-on": 20.0,
            "pair02-on": 19.6, "pair02-off": 20.0,
        }
        self.fake_runner = self.tmp / "fake-runner.py"
        self.fake_runner.write_text(
            FAKE_RUNNER_TEMPLATE.replace("__TIMINGS__", json.dumps(timings)),
            encoding="utf-8")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def argv(self, out, *extra):
        return ["--off-runtime", str(self.off_worker), "--on-runtime", str(self.on_worker),
                "--cli", str(self.tmp / "chrix.exe"), "--assets", str(self.tmp / "assets"),
                "--out", str(out), "--runner", str(self.fake_runner),
                "--pairs", "2", "--warmups", "1", *extra]

    def test_run_compare_drives_fake_runner_with_shared_warm_cache(self):
        out = self.tmp / "out"
        cache = self.tmp / "cache"
        cfg = make_cfg(self.tmp, pairs=2, warmups=1, allowed_gap=0.05)
        cfg.update({"out": str(out), "cacheDir": str(cache),
                    "runtimes": {"off": str(self.off_worker), "on": str(self.on_worker)},
                    "cli": str(self.tmp / "chrix.exe"), "assets": str(self.tmp / "assets")})
        result = cmp.run_compare(cfg, runner=self.fake_runner, log=lambda *_: None)
        self.assertTrue(result["passed"], result["reasons"])
        self.assertTrue((out / "runs.json").is_file())
        self.assertTrue((out / "result.json").is_file())
        evidence = json.loads((out / "runs.json").read_text(encoding="utf-8"))
        self.assertEqual(len(evidence["runs"]), 6)
        self.assertEqual([rec["arm"] for rec in evidence["runs"] if rec["phase"] == "warmup"],
                         ["off", "on"])
        pair_orders = [(rec["pair"], rec["arm"], rec["position"]) for rec in evidence["runs"]
                       if rec["phase"] == "pair"]
        self.assertEqual(pair_orders, [(1, "off", 0), (1, "on", 1),
                                       (2, "on", 0), (2, "off", 1)])
        for rec in evidence["runs"]:
            run_dir = Path(rec["runDir"])
            argv = json.loads((run_dir / "argv.json").read_text(encoding="utf-8"))
            env = json.loads((run_dir / "env.json").read_text(encoding="utf-8"))
            self.assertIn("--locked", argv)
            self.assertIn("--execution-stats", argv)
            self.assertEqual(argv[argv.index("--mode") + 1], "jit")
            self.assertEqual(argv[argv.index("--out") + 1], str(run_dir))
            self.assertEqual(env["CHRIX_JITCACHE_DIR"], str(cache))
            self.assertEqual(env["CHRIX_JITCACHE_VCPUS"], "1")
            self.assertNotIn("CHRIX_NO_JITCACHE", env)
        self.assertTrue((cache / f"{TAGS['off']}-1.bin").is_file())
        self.assertTrue((cache / f"{TAGS['on']}-1.bin").is_file())
        self.assertEqual(result["statistics"]["validPairs"], 2)
        self.assertAlmostEqual(result["statistics"]["ratioMedian"],
                               (20.4 / 20.0 + 20.0 / 19.6) / 2)
        # Re-judging the saved evidence with a tighter gap flips the gate.
        tight = cmp.evaluate(evidence, allowed_gap=0.001)
        self.assertFalse(tight["passed"])
        self.assertFalse(tight["checks"]["gap"]["ok"])

    def test_cli_dry_run_does_not_execute_and_analyze_rejudges(self):
        out = self.tmp / "cli-out"
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            code = cmp.main(self.argv(out, "--dry-run"))
        self.assertEqual(code, 0)
        text = stdout.getvalue()
        self.assertIn("fake-runner.py", text)
        self.assertIn("pair01-off", text)
        self.assertIn("warmup01-on", text)
        self.assertFalse((out / "runs").exists())
        self.assertFalse((out / "runs.json").exists())
        # Default runner in dry-run is the existing locked-npm runner.
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            code = cmp.main(["--off-runtime", str(self.off_worker),
                             "--on-runtime", str(self.on_worker),
                             "--cli", str(self.tmp / "chrix.exe"),
                             "--assets", str(self.tmp / "assets"),
                             "--out", str(self.tmp / "default-out"), "--dry-run"])
        self.assertEqual(code, 0)
        self.assertIn("native-ubuntu.py", stdout.getvalue())

        with contextlib.redirect_stdout(io.StringIO()):
            code = cmp.main(self.argv(out, "--cache-dir", str(self.tmp / "cli-cache")))
        self.assertEqual(code, 0, "end-to-end fake runner run should pass")
        result = json.loads((out / "result.json").read_text(encoding="utf-8"))
        self.assertTrue(result["passed"])
        self.assertTrue(result["checks"]["warm_cache"]["ok"])
        self.assertEqual(result["checks"]["warm_cache"]["cacheDir"], str(self.tmp / "cli-cache"))

        with contextlib.redirect_stdout(io.StringIO()):
            code = cmp.main(["--analyze", str(out), "--allowed-gap", "0.001"])
        self.assertEqual(code, 1)
        result = json.loads((out / "result.json").read_text(encoding="utf-8"))
        self.assertFalse(result["passed"])
        self.assertFalse(result["checks"]["gap"]["ok"])

        with contextlib.redirect_stdout(io.StringIO()):
            code = cmp.main(["--analyze", str(out), "--allowed-gap", "0.5"])
        self.assertEqual(code, 0)

    def test_cli_rejects_bad_inputs_with_exit_2(self):
        out = self.tmp / "bad-out"
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(cmp.main(self.argv(out, "--pairs", "0")), 2)
            self.assertEqual(cmp.main(self.argv(out, "--allowed-gap", "-0.1")), 2)
            self.assertEqual(cmp.main(self.argv(out, "--cpus", "9")), 2)
            self.assertEqual(cmp.main(["--off-runtime", str(self.tmp / "missing"),
                                       "--on-runtime", str(self.on_worker),
                                       "--cli", str(self.tmp / "chrix.exe"),
                                       "--assets", str(self.tmp / "assets"),
                                       "--out", str(out), "--runner", str(self.fake_runner)]), 2)
            self.assertEqual(cmp.main(["--base-runtime", str(self.off_worker.parent),
                                       "--off-dll", str(self.tmp / "missing.dll"),
                                       "--out", str(out)]), 2)
            self.assertEqual(cmp.main(["--out", str(out)]), 2)
            self.assertEqual(cmp.main(["--analyze", str(self.tmp / "nope")]), 2)

    def test_staged_dll_mode_builds_two_arms_from_one_base_runtime(self):
        base_root = self.tmp / "base"
        shutil.copytree(self.off_worker.parent, base_root)
        off_dll = self.tmp / "builds" / "off" / "chrix-aot.dll"
        on_dll = self.tmp / "builds" / "on" / "chrix-aot.dll"
        for dll, arm in ((off_dll, "off"), (on_dll, "on")):
            dll.parent.mkdir(parents=True)
            source = self.off_worker / "chrix-aot.dll" if arm == "off" else self.on_worker / "chrix-aot.dll"
            sidecar = source.with_suffix(".json")
            shutil.copy2(source, dll)
            shutil.copy2(sidecar, dll.with_suffix(".json"))
        out = self.tmp / "staged-out"
        argv = ["--base-runtime", str(base_root / "worker"),
                "--off-dll", str(off_dll), "--on-dll", str(on_dll),
                "--cli", str(self.tmp / "chrix.exe"), "--assets", str(self.tmp / "assets"),
                "--out", str(out), "--runner", str(self.fake_runner),
                "--pairs", "2", "--warmups", "1", "--cache-dir", str(self.tmp / "staged-cache")]
        with contextlib.redirect_stdout(io.StringIO()):
            code = cmp.main(argv)
        self.assertEqual(code, 0)
        result = json.loads((out / "result.json").read_text(encoding="utf-8"))
        self.assertTrue(result["passed"], result["reasons"])
        self.assertEqual(result["arms"]["off"]["offlineAot"], "off")
        self.assertEqual(result["arms"]["on"]["offlineAot"], "on")
        self.assertTrue((out / "stage" / "off" / "worker" / "chrix-aot.dll").is_file())
        self.assertTrue((out / "stage" / "on" / "worker" / "chrix-aot.dll").is_file())


if __name__ == "__main__":
    unittest.main()
