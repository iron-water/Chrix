#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Independent design oracle (draft responses, not the CLI wire contract), mock wire service and fixtures (P0-01/P0-03).

Run from the repository root:

    python -B -u tests/task-v1/test_contract.py

Only the Python standard library is used. The tests do not read docs/, do not
use the network, other repositories, a model or WHP. The six order cells, the
stale service, candidate reordering, wrong-data diagnosis, script reuse and the
pre-dispatch rejections are exercised in fresh processes or fresh in-memory
mock service instances.
"""

from __future__ import annotations

from copy import deepcopy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import queue
import subprocess
import sys
import tempfile
import threading
import unittest

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
API = HERE / "oracle"
FIXTURE = HERE / "fixture"
RUNNER = FIXTURE / "runner.py"
SERVICE = FIXTURE / "service.py"
MOCK_CLI = API / "mock_service.py"
NEXT_TOKEN_HASH = "1ce0c8ffbf7c591c9f178b9e19705dabc8844f217c99f16d9095a99fe6120355"


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


verify = _load("task_v1_verify_tests", API / "verify.py")
mock_service = _load("task_v1_mock_tests", API / "mock_service.py")
CONTRACT = verify.load_contract()
VECTORS = verify.load_vectors()


def parse_single_json(raw):
    text = raw.decode("utf-8") if isinstance(raw, bytes) else raw
    stripped = text.lstrip()
    decoder = json.JSONDecoder()
    obj, end = decoder.raw_decode(stripped)
    if stripped[end:].strip():
        raise AssertionError(f"stdout has trailing data: {stripped[end:]!r}")
    return obj


def request(method, params):
    return {"method": method, "params": params}


def plan_params(**overrides):
    params = deepcopy(CONTRACT["samples"]["compareRequest"]["params"])
    for key, value in overrides.items():
        if value is _DELETE:
            params.pop(key, None)
        else:
            params[key] = value
    return params


class _Delete:
    pass


_DELETE = _Delete()


def assert_ok(testcase, response, method=None):
    testcase.assertIs(type(response.get("ok")), bool, response)
    testcase.assertIs(response["ok"], True, response)
    testcase.assertIn("result", response)
    testcase.assertNotIn("error", response)
    if method is not None:
        testcase.assertEqual(verify.validate_success_response(method, response, CONTRACT), [])


def assert_error(testcase, response, code):
    testcase.assertIs(response.get("ok"), False, response)
    testcase.assertIn("error", response)
    testcase.assertNotIn("result", response)
    testcase.assertEqual(response["error"]["code"], code)
    testcase.assertEqual(set(response["error"]), {"code", "message"})
    testcase.assertEqual(verify.validate_error_response(response, CONTRACT), [])


def run_runner(payload=None, cwd=None, raw=None):
    data = raw if raw is not None else json.dumps(payload).encode("utf-8")
    return subprocess.run([sys.executable, "-I", "-B", str(RUNNER)],
                          input=data, capture_output=True, cwd=cwd, timeout=30)


def runner_output(payload, cwd):
    proc = run_runner(payload, cwd=cwd)
    if proc.returncode != 0:
        raise AssertionError(f"runner failed rc={proc.returncode}: {proc.stdout!r} {proc.stderr!r}")
    if proc.stderr:
        raise AssertionError(f"runner wrote stderr: {proc.stderr!r}")
    return parse_single_json(proc.stdout)


def make_runner_evaluator(cwd):
    sources = VECTORS["orders"]["sources"]
    hashes = {state: verify.sha256_hex(sql) for state, sql in sources.items()}

    def evaluate(call):
        state, data = call["state"], call["data"]
        out = runner_output({"source": sources[state], "data": data}, cwd)
        return {"observed": out["observed"],
                "loaded": state if out["loaded"] == hashes[state] else "unknown",
                "data": out["data"], "clean": True, "reusedCalls": 0,
                "identityKnown": True, "pendingEffect": False,
                "verifiedBy": "controlled-launch"}

    return evaluate


class ServiceProcess:
    def __init__(self, path, cwd):
        self.proc = subprocess.Popen(
            [sys.executable, "-I", "-B", str(SERVICE), str(path)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            cwd=str(cwd))

    def ask(self, action, timeout=20):
        self.proc.stdin.write((json.dumps({"action": action}) + "\n").encode("utf-8"))
        self.proc.stdin.flush()
        box = queue.Queue()

        def read_line():
            box.put(self.proc.stdout.readline())

        thread = threading.Thread(target=read_line, daemon=True)
        thread.start()
        line = box.get(timeout=timeout)
        if not line:
            raise AssertionError("service closed stdout unexpectedly")
        return parse_single_json(line)

    def close(self):
        try:
            self.proc.stdin.close()
        except OSError:
            pass
        code = self.proc.wait(timeout=20)
        stderr = self.proc.stderr.read().decode("utf-8", "replace")
        self.proc.stdout.close()
        self.proc.stderr.close()
        return code, stderr


class ContractVerifierTests(unittest.TestCase):
    def test_verify_all_passes(self):
        summary = verify.verify_all()
        self.assertEqual(summary["methods"], 8)
        self.assertEqual(summary["errors"], 13)
        self.assertEqual(summary["orderCells"], 6)
        self.assertEqual(summary["requests"], 9)
        self.assertEqual(summary["receiptSamples"], 7)
        self.assertEqual(summary["errorSamples"], 6)
        self.assertEqual(summary["negativeRequests"], 28)
        self.assertEqual(summary["classification"], 8)

    def test_wire_shape_locked(self):
        envelope = CONTRACT["envelope"]
        self.assertEqual(envelope["request"], {"method": "string", "params": "object"})
        self.assertEqual(envelope["success"], {"ok": True, "result": "object"})
        self.assertEqual(envelope["failure"], {"ok": False, "error": {"code": "ErrorCode", "message": "string"}})
        self.assertEqual(set(CONTRACT["methods"]), {
            "task.run", "task.observe", "case.capture", "case.try", "case.compare",
            "artifact.take", "task.handover", "task.release"})
        for name, spec in CONTRACT["methods"].items():
            params_name = spec["request"]["$ref"].split("/")[-1]
            required = CONTRACT["definitions"][params_name]["required"]
            self.assertIn("taskId", required, name)
            if name == "task.observe":
                self.assertFalse(spec["guards"]["requestId"])
                self.assertEqual(spec["guards"]["leaseEpoch"], "never")
            elif name == "task.run":
                self.assertTrue(spec["guards"]["requestId"])
                self.assertEqual(spec["guards"]["leaseEpoch"], "never")
                self.assertEqual(spec["guards"]["revision"], "never")
                for field in ("runtime", "checkRef", "dataBaseline", "maxExecutions"):
                    self.assertIn(field, required)
            else:
                self.assertTrue(spec["guards"]["requestId"])
                self.assertIn("requestId", required)
                self.assertEqual(spec["guards"]["leaseEpoch"], "always")
                self.assertIn("leaseEpoch", required)
                self.assertIn("expectedRevision", required)
        observe_props = CONTRACT["definitions"]["TaskObserveParams"]["properties"]
        self.assertEqual(set(observe_props), {"taskId", "since", "maxBytes", "waitMs"})
        run_props = CONTRACT["definitions"]["TaskRunParams"]["properties"]
        self.assertEqual(set(run_props), {"taskId", "requestId", "runtime", "checkRef",
                                          "dataBaseline", "maxExecutions", "sources", "goal", "ttlSeconds"})
        self.assertEqual(CONTRACT["definitions"]["Runtime"]["enum"], ["host-fixture", "chrix-linux"])

    def test_plan_samples_are_locked(self):
        samples = CONTRACT["samples"]
        self.assertEqual(samples["compareRequest"], verify.PLAN_COMPARE_REQUEST)
        self.assertEqual(samples["compareSummary"], verify.PLAN_COMPARE_SUMMARY)
        self.assertEqual(samples["handoverView"], verify.PLAN_HANDOVER_VIEW)
        self.assertEqual(verify.validate_request(samples["compareRequest"], CONTRACT), [])
        self.assertEqual(verify.validate_params("case.compare", samples["compareRequest"]["params"], CONTRACT), [])
        self.assertEqual(verify.validate_definition("TaskView", samples["handoverView"], CONTRACT), [])
        self.assertEqual(verify.validate_definition("CaseCompareSummary", samples["compareSummary"], CONTRACT), [])
        self.assertEqual(verify.validate_definition("CapabilitiesResult", samples["capabilities"], CONTRACT), [])
        self.assertEqual(set(samples["capabilities"]["methods"]), set(CONTRACT["methods"]))

    def test_verifier_rejects_tampered_contract(self):
        tampered = deepcopy(CONTRACT)
        tampered["samples"]["compareRequest"]["params"]["candidates"] = ["S2", "S1"]
        with self.assertRaises(verify.ContractError):
            verify.verify_contract(tampered)
        tampered = deepcopy(CONTRACT)
        tampered["methods"]["case.compare"]["guards"]["trustedCheck"] = False
        with self.assertRaises(verify.ContractError):
            verify.verify_contract(tampered)
        tampered = deepcopy(CONTRACT)
        tampered["definitions"]["TaskRunParams"]["required"].remove("taskId")
        with self.assertRaises(verify.ContractError):
            verify.verify_contract(tampered)
        tampered = deepcopy(CONTRACT)
        tampered["methods"]["task.run"]["guards"]["leaseEpoch"] = "always"
        with self.assertRaises(verify.ContractError):
            verify.verify_contract(tampered)

    def test_verifier_rejects_tampered_order_grid(self):
        tampered = deepcopy(VECTORS)
        tampered["orders"]["grid"][2]["observed"] = [None, 75]
        with self.assertRaises(verify.ContractError):
            verify.verify_vectors(CONTRACT, tampered)
        tampered = deepcopy(VECTORS)
        tampered["orders"]["grid"][0]["loaded"] = "0" * 64
        with self.assertRaises(verify.ContractError):
            verify.verify_vectors(CONTRACT, tampered)
        tampered = deepcopy(VECTORS)
        tampered["orders"]["grid"].pop()
        with self.assertRaises(verify.ContractError):
            verify.verify_vectors(CONTRACT, tampered)

    def test_verifier_rejects_tampered_negative_vector(self):
        tampered = deepcopy(VECTORS)
        tampered["negativeRequests"][0]["error"] = "lease-expired"
        with self.assertRaises(verify.ContractError):
            verify.verify_vectors(CONTRACT, tampered)
        tampered = deepcopy(VECTORS)
        tampered["errorSamples"][0]["response"]["error"]["details"] = {"dispatched": False}
        with self.assertRaises(verify.ContractError):
            verify.verify_vectors(CONTRACT, tampered)

    def test_error_catalog_and_guards(self):
        catalog = CONTRACT["errors"]
        used = set()
        for spec in CONTRACT["methods"].values():
            used.update(spec["errors"])
        self.assertEqual(used, set(catalog))
        self.assertEqual(set(catalog), set(CONTRACT["definitions"]["ErrorCode"]["enum"]))
        self.assertEqual(len(catalog), 13)


class MockPositiveVectorTests(unittest.TestCase):
    def test_positive_vectors_accepted(self):
        receipts = {sample["id"]: sample for sample in VECTORS["receiptSamples"]}
        for vector in VECTORS["requests"]:
            with self.subTest(vector=vector["id"]):
                service = mock_service.MockService()
                response = service.handle(request(vector["method"], vector["params"]))
                assert_ok(self, response, vector["method"])
                expect = vector["expect"]
                self.assertEqual(service.dispatch_count, expect["dispatchDelta"])
                for path, want in expect.get("checks", {}).items():
                    self.assertTrue(verify.json_equal(verify.dotted(response["result"], path), want),
                                    f"{vector['id']} {path}: {verify.dotted(response['result'], path)!r} != {want!r}")
                if "equalsSample" in expect:
                    self.assertTrue(verify.json_equal(response["result"], CONTRACT["samples"][expect["equalsSample"]]))
                if "summarySample" in expect:
                    self.assertTrue(verify.json_equal(verify.project_summary(response["result"]),
                                                     CONTRACT["samples"][expect["summarySample"]]))
                if vector["id"] in receipts:
                    self.assertEqual(receipts[vector["id"]]["method"], vector["method"])
                    self.assertEqual(response["result"], receipts[vector["id"]]["result"])

    def test_observe_matches_handover_view(self):
        service = mock_service.MockService()
        response = service.handle(request("task.observe", {"taskId": "orders-7"}))
        assert_ok(self, response, "task.observe")
        self.assertEqual(response["result"], verify.PLAN_HANDOVER_VIEW)

    def test_compare_plan_receipt(self):
        service = mock_service.MockService()
        response = service.handle(verify.PLAN_COMPARE_REQUEST)
        assert_ok(self, response, "case.compare")
        receipt = response["result"]
        self.assertEqual(verify.validate_result("case.compare", receipt, CONTRACT), [])
        self.assertEqual(verify.project_summary(receipt), verify.PLAN_COMPARE_SUMMARY)
        self.assertEqual(receipt["outcome"], "compared")
        self.assertFalse(receipt["advance"])
        self.assertEqual([item["role"] for item in receipt["executions"]], ["baseline", "trial", "trial"])
        self.assertEqual([item["candidate"] for item in receipt["executions"]], [None, "S1", "S2"])
        self.assertEqual(receipt["budget"], {"maxExecutions": 3, "usedExecutions": 3, "remainingChecks": 0})
        self.assertEqual(receipt["provenance"]["checkRef"], "prices-v1")
        self.assertEqual(receipt["observation"], {"complete": True, "readSetComplete": True, "baselineId": "prices-v1-base"})
        self.assertEqual(receipt["revision"], 43)
        self.assertEqual(receipt["request"], verify.PLAN_COMPARE_REQUEST["params"])
        self.assertEqual(service.dispatch_count, 3)
        self.assertEqual(service.remaining_checks, 0)

    def test_run_default_fixture_and_capture(self):
        service = mock_service.MockService()
        run = service.handle(request("task.run", {
            "taskId": "orders-7", "requestId": "orders-run-01", "runtime": "host-fixture",
            "checkRef": "prices-v1", "dataBaseline": "D0", "maxExecutions": 3,
        }))
        assert_ok(self, run, "task.run")
        self.assertEqual(run["result"]["executionId"], "exec-01")
        self.assertEqual(run["result"]["remainingChecks"], 3)
        self.assertEqual(service.dispatch_count, 1)
        capture = service.handle(request("case.capture", {
            "taskId": "orders-7", "leaseEpoch": 4, "expectedRevision": 43,
            "requestId": "orders-capture-after-run", "caseId": "orders-null",
            "executionId": run["result"]["executionId"],
        }))
        assert_ok(self, capture, "case.capture")
        self.assertEqual(capture["result"]["triggerInput"],
                         {"workspace": "S0", "data": "D0", "checkRef": "prices-v1"})
        self.assertEqual(capture["result"]["capture"], "restorable")

    def test_run_custom_sources_swap_follows_content(self):
        sources = VECTORS["orders"]["sources"]
        swapped = {"S0": sources["S0"], "S1": sources["S2"], "S2": sources["S1"]}
        service = mock_service.MockService()
        run = service.handle(request("task.run", {
            "taskId": "orders-7", "requestId": "orders-run-swap", "runtime": "host-fixture",
            "checkRef": "prices-v1", "dataBaseline": "D0", "maxExecutions": 3, "sources": swapped,
        }))
        assert_ok(self, run, "task.run")
        self.assertEqual(run["result"]["revision"], 43)
        compare = service.handle(request("case.compare", plan_params(
            expectedRevision=43, requestId="orders-check-swap")))
        assert_ok(self, compare, "case.compare")
        receipt = compare["result"]
        self.assertEqual([trial["state"] for trial in receipt["trials"]], ["S1", "S2"])
        self.assertEqual([trial["result"] for trial in receipt["trials"]], ["failed", "passed"])
        self.assertEqual(receipt["outcome"], "compared")
        self.assertEqual(receipt["next"],
                         [{"action": "check-composed-state", "candidate": "S2", "requiresBudget": True}])
        self.assertEqual(receipt["trials"][1]["observed"], [100, 75])
        self.assertEqual(receipt["trials"][0]["observed"], [None, 75])

    def test_compare_with_runner_evaluator(self):
        with tempfile.TemporaryDirectory() as work:
            service = mock_service.MockService(evaluator=make_runner_evaluator(work))
            response = service.handle(verify.PLAN_COMPARE_REQUEST)
            assert_ok(self, response, "case.compare")
            receipt = response["result"]
            self.assertEqual(verify.project_summary(receipt), verify.PLAN_COMPARE_SUMMARY)
            self.assertEqual(receipt["baseline"]["observed"], [None, 75])
            self.assertEqual(receipt["trials"][0]["observed"], [100, 75])
            self.assertEqual(receipt["trials"][1]["observed"], [None, 75])
            self.assertEqual(os.listdir(work), [])

    def test_artifact_manifest_digest(self):
        service = mock_service.MockService()
        response = service.handle(request("artifact.take", {
            "taskId": "orders-7", "leaseEpoch": 4, "expectedRevision": 42,
            "requestId": "orders-take-digest", "artifactId": "artifact-01",
        }))
        assert_ok(self, response, "artifact.take")
        result = response["result"]
        source = VECTORS["orders"]["sources"]["S1"]
        self.assertEqual(result["manifest"], [{
            "path": "pricing.sql",
            "digest": verify.sha256_hex(source),
            "bytes": len(source.encode("utf-8")),
        }])
        self.assertEqual(result["digest"], verify.sha256_hex(verify.canonical_json(result["manifest"])))
        self.assertEqual(result["source"], {"taskId": "orders-7", "state": "S1"})


class MockCompareScenarioTests(unittest.TestCase):
    def test_d1_not_reproduced_and_wrong_data(self):
        grid = {(cell["state"], cell["data"]): cell for cell in VECTORS["orders"]["grid"]}
        self.assertEqual(grid[("S1", "D1")]["result"], "passed")
        self.assertEqual(grid[("S2", "D1")]["result"], "passed")
        service = mock_service.MockService()
        response = service.handle(request("case.compare", plan_params(dataBaseline="D1", requestId="orders-check-d1")))
        assert_ok(self, response, "case.compare")
        receipt = response["result"]
        self.assertEqual(receipt["outcome"], "notReproduced")
        self.assertEqual(receipt["baseline"]["result"], "notReproduced")
        self.assertEqual(receipt["baseline"]["observed"], [100, 75])
        self.assertEqual(receipt["baseline"]["data"], "D1")
        self.assertEqual([trial["result"] for trial in receipt["trials"]], ["notRun", "notRun"])
        self.assertEqual([trial["loaded"] for trial in receipt["trials"]], [None, None])
        self.assertEqual(receipt["next"], [])
        self.assertFalse(receipt["advance"])
        self.assertEqual(len(receipt["executions"]), 1)
        self.assertEqual(receipt["budget"]["usedExecutions"], 1)
        self.assertEqual(receipt["budget"]["remainingChecks"], 2)
        self.assertFalse(receipt["observation"]["complete"])
        self.assertEqual(service.dispatch_count, 1)

    def test_swapped_candidates_follow_content(self):
        service = mock_service.MockService()
        params = plan_params(candidates=["S2", "S1"], requestId="orders-check-swap")
        response = service.handle(request("case.compare", params))
        assert_ok(self, response, "case.compare")
        receipt = response["result"]
        self.assertEqual([trial["state"] for trial in receipt["trials"]], ["S2", "S1"])
        self.assertEqual([trial["result"] for trial in receipt["trials"]], ["failed", "passed"])
        self.assertEqual(receipt["outcome"], "compared")
        self.assertEqual(receipt["next"], [{"action": "check-composed-state", "candidate": "S1", "requiresBudget": True}])
        self.assertFalse(receipt["advance"])
        self.assertEqual(receipt["provenance"]["candidateSources"], {"S2": "S2", "S1": "S1"})

    def test_budget_partial_marks_not_run(self):
        service = mock_service.MockService()
        params = plan_params(maxExecutions=2, requestId="orders-check-partial")
        response = service.handle(request("case.compare", params))
        assert_ok(self, response, "case.compare")
        receipt = response["result"]
        self.assertEqual(receipt["outcome"], "inconclusive")
        self.assertEqual([trial["result"] for trial in receipt["trials"]], ["passed", "notRun"])
        self.assertEqual(receipt["trials"][1]["reason"], "budget")
        self.assertEqual(receipt["next"], [
            {"action": "check-composed-state", "candidate": "S1", "requiresBudget": True},
            {"action": "continue-compare", "candidate": "S2", "requiresBudget": True},
        ])
        self.assertEqual(receipt["budget"], {"maxExecutions": 2, "usedExecutions": 2, "remainingChecks": 1})
        self.assertEqual(len(receipt["executions"]), 2)
        self.assertEqual(service.dispatch_count, 2)

    def test_budget_exhausted_before_dispatch(self):
        service = mock_service.MockService()
        first = service.handle(verify.PLAN_COMPARE_REQUEST)
        assert_ok(self, first, "case.compare")
        self.assertEqual(first["result"]["budget"]["remainingChecks"], 0)
        self.assertEqual(service.dispatch_count, 3)
        second = service.handle(request("case.compare", plan_params(
            requestId="orders-check-02", expectedRevision=43)))
        assert_error(self, second, "budget-exhausted")
        self.assertEqual(service.dispatch_count, 3)
        self.assertEqual(service.remaining_checks, 0)

    def test_stale_service_is_not_passed(self):
        base = mock_service.MockService()

        def evaluator(call):
            sample = base._synthetic_evaluator(call)
            if call["role"] == "trial" and call["state"] == "S1":
                sample["loaded"] = "S0"
            return sample

        service = mock_service.MockService(evaluator=evaluator)
        response = service.handle(verify.PLAN_COMPARE_REQUEST)
        assert_ok(self, response, "case.compare")
        receipt = response["result"]
        self.assertEqual(receipt["trials"][0]["result"], "stale-service")
        self.assertEqual(receipt["trials"][0]["loaded"], "S0")
        self.assertEqual(receipt["trials"][1]["result"], "failed")
        self.assertEqual(receipt["outcome"], "differentConditions")
        self.assertEqual(receipt["next"], [])
        self.assertFalse(receipt["advance"])
        self.assertFalse(receipt["observation"]["complete"])
        self.assertFalse(receipt["observation"]["readSetComplete"])
        self.assertEqual(receipt["executions"][1]["result"], "stale-service")

    def test_script_reuse_is_continued(self):
        base = mock_service.MockService()

        def evaluator(call):
            sample = base._synthetic_evaluator(call)
            if call["role"] == "trial" and call["state"] == "S1":
                sample["reusedCalls"] = 1
            return sample

        service = mock_service.MockService(evaluator=evaluator)
        response = service.handle(verify.PLAN_COMPARE_REQUEST)
        assert_ok(self, response, "case.compare")
        receipt = response["result"]
        self.assertEqual(receipt["trials"][0]["result"], "continued")
        self.assertEqual(receipt["trials"][0]["reusedCalls"], 1)
        self.assertEqual(receipt["outcome"], "differentConditions")
        self.assertEqual(receipt["next"], [])
        self.assertFalse(receipt["advance"])

    def test_unknown_identity_is_unknown(self):
        base = mock_service.MockService()

        def evaluator(call):
            sample = base._synthetic_evaluator(call)
            if call["role"] == "trial" and call["state"] == "S1":
                sample["identityKnown"] = False
                sample["loaded"] = "unknown"
                sample["verifiedBy"] = "unknown"
            return sample

        service = mock_service.MockService(evaluator=evaluator)
        response = service.handle(verify.PLAN_COMPARE_REQUEST)
        assert_ok(self, response, "case.compare")
        receipt = response["result"]
        self.assertEqual(receipt["trials"][0]["result"], "unknown")
        self.assertEqual(receipt["trials"][0]["loaded"], "unknown")
        self.assertEqual(receipt["trials"][0]["verifiedBy"], "unknown")
        self.assertEqual(receipt["outcome"], "differentConditions")
        self.assertFalse(receipt["advance"])

    def test_pending_effect_requires_reconcile(self):
        base = mock_service.MockService()

        def evaluator(call):
            sample = base._synthetic_evaluator(call)
            if call["role"] == "trial" and call["state"] == "S1":
                sample["pendingEffect"] = True
            return sample

        service = mock_service.MockService(evaluator=evaluator)
        response = service.handle(verify.PLAN_COMPARE_REQUEST)
        assert_ok(self, response, "case.compare")
        receipt = response["result"]
        self.assertEqual(receipt["trials"][0]["result"], "reconcile")
        self.assertEqual(receipt["outcome"], "differentConditions")
        self.assertFalse(receipt["advance"])

    def test_contradictory_samples_are_inconclusive(self):
        base = mock_service.MockService()

        def evaluator(call):
            sample = base._synthetic_evaluator(call)
            if call["role"] == "trial" and call["state"] == "S1":
                return {"samples": [
                    {"observed": [100, 75], "loaded": "S1", "data": "D0", "clean": True, "reusedCalls": 0},
                    {"observed": [None, 75], "loaded": "S1", "data": "D0", "clean": True, "reusedCalls": 0},
                ]}
            return sample

        service = mock_service.MockService(evaluator=evaluator)
        response = service.handle(verify.PLAN_COMPARE_REQUEST)
        assert_ok(self, response, "case.compare")
        receipt = response["result"]
        trial = receipt["trials"][0]
        self.assertEqual(trial["result"], "inconclusive")
        self.assertEqual([item["result"] for item in trial["samples"]], ["passed", "failed"])
        self.assertEqual(receipt["outcome"], "inconclusive")
        self.assertEqual(receipt["executions"][1]["result"], "inconclusive")
        self.assertEqual(receipt["next"], [])
        self.assertFalse(receipt["advance"])


class MockGuardTests(unittest.TestCase):
    def test_negative_vectors_rejected_before_dispatch(self):
        for vector in VECTORS["negativeRequests"]:
            with self.subTest(vector=vector["id"]):
                service = mock_service.MockService()
                response = service.handle(request(vector["method"], vector["params"]))
                assert_error(self, response, vector["error"])
                self.assertEqual(service.dispatch_count, 0)
                self.assertEqual(service.remaining_checks, 3)
                self.assertEqual(service.exec_counter, 0)

    def test_error_samples_match_mock(self):
        samples = {sample["id"]: sample["response"] for sample in VECTORS["errorSamples"]}
        service = mock_service.MockService()
        self.assertEqual(service.handle(request("case.compare", plan_params(requestId=_DELETE))),
                         samples["missing-request-id"])
        self.assertEqual(service.handle(request("case.compare", plan_params(checkRef=_DELETE))),
                         samples["missing-trusted-check"])
        self.assertEqual(service.handle(request("case.compare", plan_params(leaseEpoch=3))),
                         samples["lease-expired"])
        self.assertEqual(service.handle(request("task.run", {
            "taskId": "orders-7", "requestId": "orders-run-linux", "runtime": "chrix-linux",
            "checkRef": "prices-v1", "dataBaseline": "D0", "maxExecutions": 3,
        })), samples["unsupported-capability"])
        first = service.handle(verify.PLAN_COMPARE_REQUEST)
        assert_ok(self, first, "case.compare")
        self.assertEqual(service.handle(request("case.compare", plan_params(candidates=["S2", "S1"]))),
                         samples["request-conflict"])
        self.assertEqual(service.handle(request("case.compare", plan_params(
            requestId="orders-check-02", expectedRevision=43))), samples["budget-exhausted"])

    def test_missing_check_and_request_key_fail_first(self):
        for overrides, code in (
            ({"checkRef": _DELETE}, "missing-trusted-check"),
            ({"checkRef": ""}, "missing-trusted-check"),
            ({"requestId": _DELETE}, "missing-request-id"),
            ({"requestId": ""}, "missing-request-id"),
            ({"taskId": _DELETE}, "invalid-request"),
        ):
            with self.subTest(code=code, overrides=overrides):
                service = mock_service.MockService()
                response = service.handle(request("case.compare", plan_params(**overrides)))
                assert_error(self, response, code)
                self.assertEqual(service.dispatch_count, 0)
                self.assertEqual(service.remaining_checks, 3)

    def test_dedupe_replays_and_conflicts(self):
        service = mock_service.MockService()
        first = service.handle(verify.PLAN_COMPARE_REQUEST)
        assert_ok(self, first, "case.compare")
        self.assertEqual(service.dispatch_count, 3)
        replay = service.handle(verify.PLAN_COMPARE_REQUEST)
        self.assertEqual(replay, first)
        self.assertEqual(service.dispatch_count, 3)
        self.assertEqual(service.remaining_checks, 0)
        conflict = service.handle(request("case.compare", plan_params(candidates=["S2", "S1"])))
        assert_error(self, conflict, "request-conflict")
        self.assertEqual(service.dispatch_count, 3)
        conflict2 = service.handle(request("case.compare", plan_params(expectedRevision=43)))
        assert_error(self, conflict2, "request-conflict")
        self.assertEqual(service.dispatch_count, 3)

    def test_conflict_checked_before_lease(self):
        service = mock_service.MockService()
        first = service.handle(verify.PLAN_COMPARE_REQUEST)
        assert_ok(self, first, "case.compare")
        conflict = service.handle(request("case.compare", plan_params(leaseEpoch=3, candidates=["S1"])))
        assert_error(self, conflict, "request-conflict")
        self.assertEqual(service.dispatch_count, 3)

    def test_lease_and_revision_conflicts(self):
        service = mock_service.MockService()
        stale_lease = service.handle(request("case.compare", plan_params(leaseEpoch=3)))
        assert_error(self, stale_lease, "lease-expired")
        stale_revision = service.handle(request("case.compare", plan_params(expectedRevision=41)))
        assert_error(self, stale_revision, "revision-conflict")
        self.assertEqual(service.dispatch_count, 0)

    def test_unsupported_capabilities(self):
        cases = [
            ("case.compare", plan_params(vary=["data"])),
            ("case.try", {"taskId": "orders-7", "leaseEpoch": 4, "expectedRevision": 42,
                          "requestId": "orders-try-live", "caseId": "orders-null",
                          "candidate": "S1", "requireLive": True}),
            ("task.run", {"taskId": "orders-7", "requestId": "orders-run-linux",
                          "runtime": "chrix-linux", "checkRef": "prices-v1",
                          "dataBaseline": "D0", "maxExecutions": 3}),
        ]
        for method, params in cases:
            with self.subTest(method=method):
                service = mock_service.MockService()
                response = service.handle(request(method, params))
                assert_error(self, response, "unsupported-capability")
                self.assertEqual(service.dispatch_count, 0)

    def test_observe_since_window(self):
        service = mock_service.MockService()
        current = service.handle(request("task.observe", {"taskId": "orders-7", "since": "evt-88"}))
        assert_ok(self, current, "task.observe")
        self.assertNotIn("changes", current["result"])
        older = service.handle(request("task.observe", {"taskId": "orders-7", "since": "evt-86", "waitMs": 10}))
        assert_ok(self, older, "task.observe")
        self.assertIn("changes", older["result"])
        changed = service.handle(request("task.observe", {"taskId": "orders-7", "since": "evt-87", "maxBytes": 4096}))
        assert_ok(self, changed, "task.observe")
        self.assertIn("changes", changed["result"])
        self.assertEqual(changed["result"]["nextCursor"], "evt-88")
        expired = service.handle(request("task.observe", {"taskId": "orders-7", "since": "evt-85"}))
        assert_error(self, expired, "observe-expired")
        gap = service.handle(request("task.observe", {"taskId": "orders-7", "since": "evt-89"}))
        assert_error(self, gap, "event-gap")

    def test_envelope_and_unknown_method(self):
        service = mock_service.MockService()
        assert_error(self, service.handle({"method": "task.observe"}), "invalid-request")
        assert_error(self, service.handle({"method": "task.observe", "params": {}, "extra": 1}), "invalid-request")
        assert_error(self, service.handle({"method": "task.unknown", "params": {"taskId": "orders-7"}}), "invalid-request")
        assert_error(self, service.handle({"method": "task.observe", "params": {"taskId": "orders-7", "extra": 1}}), "invalid-request")
        assert_error(self, service.handle({"method": "task.observe", "params": {}}), "invalid-request")
        assert_error(self, service.handle({"method": "task.observe", "params": "nope"}), "invalid-request")
        assert_error(self, service.handle({"method": "task.observe", "params": {"taskId": "other-1"}}), "not-found")


class HandoverReleaseTests(unittest.TestCase):
    def test_handover_reauthorizes_and_invalidates_old_lease(self):
        service = mock_service.MockService()
        handover_params = {
            "taskId": "orders-7", "leaseEpoch": 4, "expectedRevision": 42,
            "requestId": "orders-handover-01", "nextTokenHash": NEXT_TOKEN_HASH,
        }
        response = service.handle(request("task.handover", handover_params))
        assert_ok(self, response, "task.handover")
        result = response["result"]
        self.assertEqual(result["handoverId"], "handover-01")
        self.assertEqual(result["revision"], 43)
        self.assertEqual(result["previousLeaseEpoch"], 4)
        self.assertEqual(result["leaseEpoch"], 5)
        self.assertEqual(result["nextTokenHash"], NEXT_TOKEN_HASH)
        self.assertEqual(result["nextCursor"], "evt-89")

        old_read = service.handle(request("task.observe", {"taskId": "orders-7"}), subject="agent-a")
        assert_error(self, old_read, "forbidden")

        new_view = service.handle(request("task.observe", {"taskId": "orders-7"}), subject="next-token-holder")
        assert_ok(self, new_view, "task.observe")
        self.assertEqual(new_view["result"]["revision"], result["revision"])
        self.assertEqual(new_view["result"]["leaseEpoch"], result["leaseEpoch"])
        self.assertEqual(new_view["result"]["nextCursor"], result["nextCursor"])
        self.assertEqual(new_view["result"]["workspace"], "S1")
        self.assertEqual(new_view["result"]["service"], {"loaded": "S0", "verifiedBy": "controlled-launch"})
        self.assertEqual(new_view["result"]["data"], {"beforeTrigger": "D0", "current": "D1"})

        old_write = service.handle(request("case.compare", plan_params(requestId="orders-check-old")), subject="agent-a")
        assert_error(self, old_write, "lease-expired")

        new_compare = service.handle(request("case.compare", plan_params(
            leaseEpoch=5, expectedRevision=43, requestId="orders-check-new")), subject="next-token-holder")
        assert_ok(self, new_compare, "case.compare")
        self.assertEqual(new_compare["result"]["outcome"], "compared")

        replay = service.handle(request("task.handover", handover_params), subject="agent-a")
        self.assertEqual(replay, response)
        conflict = service.handle(request("task.handover", {**handover_params, "nextTokenHash": "0" * 64}), subject="agent-a")
        assert_error(self, conflict, "request-conflict")

    def test_release_ends_write_lease_and_keeps_records_readable(self):
        service = mock_service.MockService()
        release_params = {
            "taskId": "orders-7", "leaseEpoch": 4, "expectedRevision": 42,
            "requestId": "orders-release-01",
        }
        response = service.handle(request("task.release", release_params))
        assert_ok(self, response, "task.release")
        result = response["result"]
        self.assertEqual(result["revision"], 43)
        self.assertEqual(result["previousLeaseEpoch"], 4)
        self.assertEqual(result["leaseEpoch"], 5)
        self.assertIs(result["released"], True)
        self.assertEqual(result["nextCursor"], "evt-89")
        self.assertNotIn("trialId", result)

        view = service.handle(request("task.observe", {"taskId": "orders-7"}))
        assert_ok(self, view, "task.observe")
        self.assertEqual(view["result"]["revision"], 43)
        self.assertEqual(view["result"]["leaseEpoch"], 5)
        self.assertEqual(view["result"]["remainingChecks"], 3)

        stale = service.handle(request("case.compare", plan_params(requestId="orders-check-after-release")))
        assert_error(self, stale, "lease-expired")
        current_epoch = service.handle(request("case.compare", plan_params(
            leaseEpoch=5, expectedRevision=43, requestId="orders-check-after-release-2")))
        assert_error(self, current_epoch, "lease-expired")
        self.assertEqual(service.dispatch_count, 0)

        replay = service.handle(request("task.release", release_params))
        self.assertEqual(replay, response)
        self.assertEqual(service.dispatch_count, 0)

    def test_release_with_trial_id(self):
        service = mock_service.MockService()
        trial = service.handle(request("case.try", {
            "taskId": "orders-7", "leaseEpoch": 4, "expectedRevision": 42,
            "requestId": "orders-try-release", "caseId": "orders-null", "candidate": "S1",
        }))
        assert_ok(self, trial, "case.try")
        trial_id = trial["result"]["trialId"]
        response = service.handle(request("task.release", {
            "taskId": "orders-7", "leaseEpoch": 4, "expectedRevision": 43,
            "requestId": "orders-release-trial", "trialId": trial_id,
        }))
        assert_ok(self, response, "task.release")
        self.assertEqual(response["result"]["trialId"], trial_id)
        self.assertEqual(response["result"]["leaseEpoch"], 5)


class MockWireCliTests(unittest.TestCase):
    def test_stdout_lines_follow_wire(self):
        run_request = {
            "method": "task.run",
            "params": {"taskId": "orders-7", "requestId": "orders-run-01", "runtime": "host-fixture",
                       "checkRef": "prices-v1", "dataBaseline": "D0", "maxExecutions": 3},
        }
        compare_request = {
            "method": "case.compare",
            "params": plan_params(expectedRevision=43, requestId="orders-check-01"),
        }
        lines = [
            json.dumps(run_request),
            json.dumps(compare_request),
            "not json",
            json.dumps({"method": "task.observe", "params": {"taskId": "orders-7", "since": "evt-89"}}),
        ]
        proc = subprocess.run([sys.executable, "-B", str(MOCK_CLI)],
                              input=("\n".join(lines) + "\n").encode("utf-8"),
                              capture_output=True, cwd=str(ROOT), timeout=30)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stderr, b"")
        replies = [parse_single_json(line) for line in proc.stdout.decode("utf-8").splitlines() if line.strip()]
        self.assertEqual(len(replies), 4)
        assert_ok(self, replies[0], "task.run")
        self.assertEqual(replies[0]["result"]["executionId"], "exec-01")
        assert_ok(self, replies[1], "case.compare")
        self.assertEqual(verify.project_summary(replies[1]["result"]), verify.PLAN_COMPARE_SUMMARY)
        assert_error(self, replies[2], "invalid-request")
        assert_ok(self, replies[3], "task.observe")
        self.assertEqual(replies[3]["result"]["revision"], 44)
        self.assertEqual(replies[3]["result"]["remainingChecks"], 0)

    def test_cli_custom_sources_swap(self):
        sources = VECTORS["orders"]["sources"]
        lines = [
            json.dumps({"method": "task.run", "params": {
                "taskId": "orders-7", "requestId": "orders-run-swap", "runtime": "host-fixture",
                "checkRef": "prices-v1", "dataBaseline": "D0", "maxExecutions": 3,
                "sources": {"S0": sources["S0"], "S1": sources["S2"], "S2": sources["S1"]},
            }}),
            json.dumps({"method": "case.compare", "params": plan_params(
                expectedRevision=43, requestId="orders-check-swap")}),
        ]
        proc = subprocess.run([sys.executable, "-B", str(MOCK_CLI)],
                              input=("\n".join(lines) + "\n").encode("utf-8"),
                              capture_output=True, cwd=str(ROOT), timeout=30)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        replies = [parse_single_json(line) for line in proc.stdout.decode("utf-8").splitlines() if line.strip()]
        self.assertEqual(len(replies), 2)
        assert_ok(self, replies[0], "task.run")
        assert_ok(self, replies[1], "case.compare")
        receipt = replies[1]["result"]
        self.assertEqual([trial["result"] for trial in receipt["trials"]], ["failed", "passed"])
        self.assertEqual(receipt["next"],
                         [{"action": "check-composed-state", "candidate": "S2", "requiresBudget": True}])


class FixtureRunnerTests(unittest.TestCase):
    def test_six_grid_in_fresh_processes(self):
        with tempfile.TemporaryDirectory() as work:
            for cell in VECTORS["orders"]["grid"]:
                with self.subTest(cell=f"{cell['state']}-{cell['data']}"):
                    payload = {"source": VECTORS["orders"]["sources"][cell["state"]], "data": cell["data"]}
                    proc = run_runner(payload, cwd=work)
                    self.assertEqual(proc.returncode, 0, proc.stdout)
                    self.assertEqual(proc.stderr, b"")
                    out = parse_single_json(proc.stdout)
                    self.assertEqual(set(out), {"observed", "loaded", "data"})
                    self.assertEqual(out["observed"], cell["observed"])
                    self.assertEqual(out["loaded"], cell["loaded"])
                    self.assertEqual(out["data"], cell["data"])
            self.assertEqual(os.listdir(work), [])

    def test_valid_read_only_queries(self):
        with tempfile.TemporaryDirectory() as work:
            out = runner_output({"source": "SELECT subtotal FROM orders ORDER BY id", "data": "D0"}, work)
            self.assertEqual(out["observed"], [100, 100])
            self.assertEqual(out["loaded"], verify.sha256_hex("SELECT subtotal FROM orders ORDER BY id"))
            out = runner_output({"source": "SELECT COUNT(*) FROM orders", "data": "D1"}, work)
            self.assertEqual(out["observed"], [2])
            out = runner_output({"source": "SELECT COALESCE(discount, -1) FROM orders ORDER BY id", "data": "D0"}, work)
            self.assertEqual(out["observed"], [-1, 25])
            self.assertEqual(os.listdir(work), [])

    def test_forbidden_sql_is_rejected_without_side_effects(self):
        forbidden = {
            "ATTACH DATABASE 'attach.db' AS x": "forbidden-sql",
            "DETACH DATABASE main": "forbidden-sql",
            "PRAGMA query_only=OFF": "forbidden-sql",
            "INSERT INTO orders VALUES (3, 1, 1)": "forbidden-sql",
            "UPDATE orders SET discount = 0": "forbidden-sql",
            "DELETE FROM orders": "forbidden-sql",
            "CREATE TABLE evil(x)": "forbidden-sql",
            "DROP TABLE orders": "forbidden-sql",
            "ALTER TABLE orders ADD COLUMN extra INTEGER": "forbidden-sql",
            "SELECT * FROM sqlite_master": "forbidden-sql",
            "SELECT * FROM pragma_table_info('orders')": "forbidden-sql",
            "SELECT load_extension('x')": "forbidden-sql",
            "SELECT random()": "forbidden-sql",
            "VACUUM INTO 'vacuum.db'": "forbidden-sql",
            "SELECT writefile('write.txt', 'x')": None,
            "BEGIN": None,
        }
        with tempfile.TemporaryDirectory() as work:
            for sql, expected in forbidden.items():
                with self.subTest(sql=sql):
                    proc = run_runner({"source": sql, "data": "D0"}, cwd=work)
                    self.assertEqual(proc.returncode, 2, proc.stdout)
                    payload = parse_single_json(proc.stdout)
                    self.assertEqual(set(payload), {"error"})
                    self.assertIn(payload["error"]["code"], {"forbidden-sql", "sql-error"})
                    if expected is not None:
                        self.assertEqual(payload["error"]["code"], expected, payload)
                    self.assertEqual(verify.validate_definition("RunnerError", payload, CONTRACT), [])
            self.assertEqual(os.listdir(work), [])

    def test_multiple_statements_and_sql_errors(self):
        with tempfile.TemporaryDirectory() as work:
            for sql in ("SELECT 1; SELECT 2", "SELECT nope FROM orders", "SELECT * FROM missing"):
                with self.subTest(sql=sql):
                    proc = run_runner({"source": sql, "data": "D0"}, cwd=work)
                    self.assertEqual(proc.returncode, 2)
                    payload = parse_single_json(proc.stdout)
                    self.assertEqual(payload["error"]["code"], "sql-error")
                    self.assertEqual(verify.validate_definition("RunnerError", payload, CONTRACT), [])

    def test_bad_shape_and_bad_value(self):
        with tempfile.TemporaryDirectory() as work:
            cases = {
                "SELECT id, subtotal FROM orders ORDER BY id": "bad-shape",
                "SELECT * FROM orders": "bad-shape",
                "SELECT CAST('ab' AS BLOB)": "bad-value",
            }
            for sql, code in cases.items():
                with self.subTest(sql=sql):
                    proc = run_runner({"source": sql, "data": "D0"}, cwd=work)
                    self.assertEqual(proc.returncode, 2)
                    payload = parse_single_json(proc.stdout)
                    self.assertEqual(payload["error"]["code"], code)
                    self.assertEqual(verify.validate_definition("RunnerError", payload, CONTRACT), [])

    def test_invalid_inputs(self):
        cases = [
            b"",
            b"not json",
            b"[]",
            b'{"source":"SELECT 1"}',
            b'{"source":"SELECT 1","data":"D0","extra":1}',
            b'{"source":"SELECT 1","data":"D2"}',
            b'{"source":5,"data":"D0"}',
            b'{"source":"","data":"D0"}',
            b'{"source":"SELECT 1","source":"SELECT 2","data":"D0"}',
            b'{"source":"SELECT 1","data":NaN}',
            b'{"source":"\\ud800","data":"D0"}',
        ]
        with tempfile.TemporaryDirectory() as work:
            for raw in cases:
                with self.subTest(raw=raw):
                    proc = run_runner(raw=raw, cwd=work)
                    self.assertEqual(proc.returncode, 2)
                    payload = parse_single_json(proc.stdout)
                    self.assertEqual(payload["error"]["code"], "invalid-input")
                    self.assertEqual(verify.validate_definition("RunnerError", payload, CONTRACT), [])
            self.assertEqual(os.listdir(work), [])

    def test_runner_matches_locked_vectors_sample(self):
        sample = VECTORS["runner"]
        with tempfile.TemporaryDirectory() as work:
            out = runner_output(sample["input"], work)
            self.assertEqual(out, sample["output"])
            self.assertEqual(verify.validate_definition("RunnerOutput", out, CONTRACT), [])

    def test_fixture_sources_do_not_reference_docs_or_projects(self):
        for path in (RUNNER, SERVICE):
            text = path.read_text(encoding="utf-8")
            self.assertNotIn("docs/", text)
            self.assertNotRegex(text, r"(?i)(?<!\w)(?:[a-z]:[\\/]|/mnt/[a-z]/)")
            self.assertNotIn("socket", text)
            self.assertNotIn("urllib", text)


class StaleServiceTests(unittest.TestCase):
    def test_stale_service_keeps_loaded_sql_after_workspace_switch(self):
        sources = VECTORS["orders"]["sources"]
        hashes = {state: verify.sha256_hex(sql) for state, sql in sources.items()}
        with tempfile.TemporaryDirectory() as work:
            sql_path = Path(work) / "pricing.sql"
            sql_path.write_text(sources["S0"], encoding="utf-8")
            service = ServiceProcess(sql_path, work)
            try:
                first = service.ask("read")
                self.assertEqual(first, {"observed": [None, 75], "loaded": hashes["S0"], "data": "D0"})

                sql_path.write_text(sources["S1"], encoding="utf-8")
                self.assertEqual(hashlib.sha256(sql_path.read_bytes()).hexdigest(), hashes["S1"])

                stale_read = service.ask("read")
                self.assertEqual(stale_read["observed"], [None, 75])
                self.assertEqual(stale_read["loaded"], hashes["S0"])
                self.assertEqual(stale_read["data"], "D0")
                stale_class = verify.classify(
                    observed=stale_read["observed"], expected=[100, 75],
                    loaded_matches=stale_read["loaded"] == hashes["S1"],
                    clean=True, data_matches=True, reused_calls=0,
                    identity_known=True, pending_effect=False)
                self.assertEqual(stale_class, "stale-service")

                filled = service.ask("fill")
                self.assertEqual(filled, {"observed": [100, 75], "loaded": hashes["S0"], "data": "D1"})
                filled_class = verify.classify(
                    observed=filled["observed"], expected=[100, 75],
                    loaded_matches=filled["loaded"] == hashes["S1"],
                    clean=True, data_matches=True, reused_calls=0,
                    identity_known=True, pending_effect=False)
                self.assertEqual(filled_class, "stale-service")

                again = service.ask("read")
                self.assertEqual(again, filled)
            finally:
                code, stderr = service.close()
            self.assertEqual(code, 0)
            self.assertEqual(stderr, "")

    def test_fresh_runner_on_switched_source_is_current(self):
        sources = VECTORS["orders"]["sources"]
        hashes = {state: verify.sha256_hex(sql) for state, sql in sources.items()}
        with tempfile.TemporaryDirectory() as work:
            out = runner_output({"source": sources["S1"], "data": "D0"}, work)
            self.assertEqual(out["observed"], [100, 75])
            self.assertEqual(out["loaded"], hashes["S1"])
            self.assertEqual(verify.classify(
                observed=out["observed"], expected=[100, 75],
                loaded_matches=out["loaded"] == hashes["S1"], clean=True,
                data_matches=True, reused_calls=0, identity_known=True,
                pending_effect=False), "passed")

    def test_service_rejects_unknown_action_and_exits_cleanly(self):
        with tempfile.TemporaryDirectory() as work:
            sql_path = Path(work) / "pricing.sql"
            sql_path.write_text(VECTORS["orders"]["sources"]["S0"], encoding="utf-8")
            service = ServiceProcess(sql_path, work)
            try:
                error = service.ask("bogus")
                self.assertEqual(error["error"]["code"], "invalid-action")
            finally:
                code, stderr = service.close()
            self.assertEqual(code, 0)
            self.assertEqual(stderr, "")


class ScriptReuseTests(unittest.TestCase):
    def test_fixed_receipts_classify_continuation_separately(self):
        reuse = json.loads((FIXTURE / "script_reuse.json").read_text(encoding="utf-8"))
        self.assertEqual(verify.validate_definition("ScriptReuseReceipt", reuse["resumed"], CONTRACT), [])
        self.assertEqual(verify.validate_definition("ScriptReuseReceipt", reuse["fresh"], CONTRACT), [])
        self.assertEqual(reuse["resumed"]["reusedCalls"], 1)
        self.assertEqual(reuse["resumed"]["attempts"], 2)
        self.assertEqual(reuse["resumed"]["executionId"], "srbk-exec-01")
        self.assertEqual(reuse["fresh"]["reusedCalls"], 0)
        self.assertEqual(reuse["fresh"]["attempts"], 1)
        self.assertEqual(reuse["fresh"]["executionId"], "srbk-exec-02")
        self.assertNotEqual(reuse["resumed"]["value"], reuse["fresh"]["value"])
        self.assertEqual(reuse["expected"]["freshExpected"], reuse["fresh"]["value"])

        resumed_class = verify.classify(
            observed=reuse["resumed"]["value"], expected=reuse["expected"]["freshExpected"],
            loaded_matches=True, clean=True, data_matches=True,
            reused_calls=reuse["resumed"]["reusedCalls"], identity_known=True, pending_effect=False)
        fresh_class = verify.classify(
            observed=reuse["fresh"]["value"], expected=reuse["expected"]["freshExpected"],
            loaded_matches=True, clean=True, data_matches=True,
            reused_calls=reuse["fresh"]["reusedCalls"], identity_known=True, pending_effect=False)
        self.assertEqual(resumed_class, "continued")
        self.assertEqual(fresh_class, "passed")
        self.assertEqual(reuse["expected"]["resumedClassification"], "continued")
        self.assertEqual(reuse["expected"]["freshClassification"], "passed")
        self.assertIs(CONTRACT["classification"]["scriptReuse"]["resumedIsCurrentVerification"], False)

    def test_script_reuse_compare_scenario(self):
        base = mock_service.MockService()

        def evaluator(call):
            sample = base._synthetic_evaluator(call)
            if call["role"] == "trial" and call["state"] == "S1":
                sample["reusedCalls"] = 1
            return sample

        service = mock_service.MockService(evaluator=evaluator)
        response = service.handle(verify.PLAN_COMPARE_REQUEST)
        assert_ok(self, response, "case.compare")
        receipt = response["result"]
        self.assertEqual(receipt["trials"][0]["result"], "continued")
        self.assertEqual(receipt["outcome"], "differentConditions")
        self.assertNotIn("check-composed-state", [item["action"] for item in receipt["next"]])
        self.assertFalse(receipt["advance"])


class IndependenceTests(unittest.TestCase):
    def test_runner_works_from_arbitrary_empty_directory(self):
        with tempfile.TemporaryDirectory() as work:
            out = runner_output({"source": VECTORS["orders"]["sources"]["S0"], "data": "D0"}, work)
            self.assertEqual(out["observed"], [None, 75])
            self.assertEqual(os.listdir(work), [])

    def test_mock_service_never_writes_files(self):
        with tempfile.TemporaryDirectory() as work:
            before = set(os.listdir(work))
            service = mock_service.MockService()
            service.handle(verify.PLAN_COMPARE_REQUEST)
            service.handle(request("task.observe", {"taskId": "orders-7"}))
            self.assertEqual(set(os.listdir(work)), before)


if __name__ == "__main__":
    unittest.main(verbosity=2)
