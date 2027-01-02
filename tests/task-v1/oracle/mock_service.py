# SPDX-License-Identifier: GPL-2.0-or-later
"""In-memory task-v1 wire service for the second-generation contract (P0-01).

Wire (one JSON request per stdin line, one JSON response per stdout line):
  request : {"method": "...", "params": {...}}
  success : {"ok": true, "result": {...}}
  failure : {"ok": false, "error": {"code": "...", "message": "..."}}

All params require taskId. Every write requires requestId; every write except
task.run also requires leaseEpoch and expectedRevision. Errors are pre-dispatch
rejections: no execution starts and no check budget is consumed.

This is a mock, not a daemon: config/journal data stays in memory and nothing
is written to disk. The default evaluator answers from the locked six-cell
order grid; when task.run supplies custom `sources`, the fixture runner
(tests/task-v1/fixture/runner.py) evaluates those SQL strings in-process with
the same read-only guard. Tests can inject evaluators for stale-service,
script-reuse and inconclusive scenarios.
"""

from __future__ import annotations

from copy import deepcopy
import hashlib
import importlib.util
import json
from pathlib import Path
import sys


def _load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


verify = _load_module("task_v1_verify_for_mock", Path(__file__).with_name("verify.py"))


def _load_fixture_runner():
    path = Path(__file__).resolve().parents[1] / "fixture" / "runner.py"
    if not path.is_file():
        return None
    return _load_module("task_v1_runner_for_mock", path)


runner = _load_fixture_runner()


def _missing_text(params, key):
    value = params.get(key)
    return value is None or value == ""


class MockService:
    """Contract-aware in-memory mock for task-v1."""

    def __init__(self, subject="agent-a", evaluator=None):
        self.contract = verify.load_contract()
        self.vectors = verify.load_vectors()
        self.subject = subject
        self.custom_evaluator = evaluator
        self.reset()

    # ------------------------------------------------------------------ state
    def reset(self):
        sample = self.contract["samples"]["handoverView"]
        self.view = deepcopy(sample)
        self.revision = sample["revision"]
        self.lease_epoch = sample["leaseEpoch"]
        self.holder = "agent-a"
        self.grants = {"agent-a": ["read", "write"]}
        self.remaining_checks = sample["remainingChecks"]
        self.dedupe = {}
        self.dispatch_count = 0
        self.exec_counter = 0
        self.cursor_num = 88
        self.handover_counter = 0
        self.trial_counter = 0
        self.trials = set()
        self.sources = deepcopy(self.vectors["orders"]["sources"])
        self.custom_sources = False
        self.execution_log = [{
            "executionId": "exec-00",
            "role": "baseline",
            "candidate": None,
            "state": "S0",
            "loaded": "S0",
            "data": "D0",
            "result": "reproduced",
            "observed": [None, 75],
            "clean": True,
            "reusedCalls": 0,
            "exitCode": 0,
            "outputDigest": verify.sha256_hex(verify.canonical_json([None, 75])),
        }]
        self.artifact_records = {
            "artifact-01": {
                "taskId": sample["taskId"],
                "state": "S1",
                "trialId": None,
                "files": [
                    {"path": "pricing.sql", "source": self.sources["S1"]},
                ],
            }
        }
        self.evaluator = self.custom_evaluator or self._synthetic_evaluator

    # -------------------------------------------------------------- envelopes
    def _error(self, code, message):
        response = {"ok": False, "error": {"code": code, "message": message}}
        errors = verify.validate_error_response(response, self.contract)
        if errors:
            raise AssertionError(f"mock produced an invalid error envelope: {errors}")
        return response

    def _ok(self, method, result):
        errors = verify.validate_result(method, result, self.contract)
        if errors:
            raise AssertionError(f"mock produced an invalid {method} result: {errors}")
        return {"ok": True, "result": result}

    def handle(self, request, subject=None):
        subject = self.subject if subject is None else subject
        if not isinstance(request, dict) or set(request) != {"method", "params"}:
            return self._error("invalid-request", "request must contain exactly method and params")
        method, params = request["method"], request["params"]
        spec = self.contract["methods"].get(method) if isinstance(method, str) else None
        if spec is None:
            return self._error("invalid-request", f"unknown method: {method}")
        if not isinstance(params, dict):
            return self._error("invalid-request", "params must be an object")
        guards = spec["guards"]
        if guards["requestId"] and _missing_text(params, "requestId"):
            return self._error("missing-request-id", "requestId is required")
        if guards["trustedCheck"] and _missing_text(params, "checkRef"):
            return self._error("missing-trusted-check", "checkRef is required")

        dedupe_key = None
        digest = None
        if guards["dedupe"] and guards["requestId"] and isinstance(params.get("requestId"), str) and params["requestId"]:
            task_key = params.get("taskId") if isinstance(params.get("taskId"), str) else ""
            dedupe_key = (subject, task_key, params["requestId"])
            digest = verify.canonical_digest({"method": method, "params": params})
            if dedupe_key in self.dedupe:
                previous_digest, previous_response = self.dedupe[dedupe_key]
                if previous_digest == digest:
                    return deepcopy(previous_response)
                return self._error("request-conflict", "requestId was already accepted with different content")

        errors = verify.validate_params(method, params, self.contract)
        if errors:
            return self._error("invalid-request", "invalid request parameters")

        if guards["leaseEpoch"] == "always":
            if params["leaseEpoch"] != self.lease_epoch or self.holder is None:
                return self._error("lease-expired", "leaseEpoch is not the current write lease")
            if subject != self.holder:
                return self._error("forbidden", "caller is not the current write holder")
        if guards["revision"] == "always" and params["expectedRevision"] != self.revision:
            return self._error("revision-conflict", "expectedRevision does not match the current task revision")
        if guards["grant"] and guards["grant"] not in self.grants.get(subject, []):
            return self._error("forbidden", f"caller lacks grant: {guards['grant']}")

        handler = getattr(self, "_" + method.replace(".", "_"))
        response = handler(params, subject)
        if response.get("ok") and dedupe_key is not None:
            self.dedupe[dedupe_key] = (digest, deepcopy(response))
        return response

    # --------------------------------------------------------------- helpers
    def _advance_cursor(self):
        self.cursor_num += 1
        return f"evt-{self.cursor_num}"

    def _next_exec(self):
        self.exec_counter += 1
        return f"exec-{self.exec_counter:02d}"

    def _synthetic_evaluator(self, call):
        state, data = call["state"], call["data"]
        if self.custom_sources and runner is not None and state in self.sources:
            out = runner.run_query(self.sources[state], data)
            return {"observed": out["observed"], "loaded": state, "data": data,
                    "clean": True, "reusedCalls": 0, "identityKnown": True,
                    "pendingEffect": False, "verifiedBy": "controlled-launch"}
        for cell in self.vectors["orders"]["grid"]:
            if cell["state"] == state and cell["data"] == data:
                return {"observed": deepcopy(cell["observed"]), "loaded": state, "data": data,
                        "clean": True, "reusedCalls": 0, "identityKnown": True,
                        "pendingEffect": False, "verifiedBy": "controlled-launch"}
        return {"observed": [], "loaded": state, "data": data, "clean": True, "reusedCalls": 0,
                "identityKnown": True, "pendingEffect": False, "verifiedBy": "controlled-launch"}

    def _normalize(self, raw, state, data, expected_loaded, data_baseline,
                   expected_observed, baseline_failure=None):
        identity_known = bool(raw.get("identityKnown", True))
        loaded = raw.get("loaded", state if identity_known else "unknown")
        if not identity_known:
            loaded = "unknown"
        verified_by = raw.get("verifiedBy", "controlled-launch" if identity_known else "unknown")
        if not identity_known:
            verified_by = "unknown"
        clean = bool(raw.get("clean", True))
        reused = int(raw.get("reusedCalls", 0))
        pending = bool(raw.get("pendingEffect", False))
        observed = deepcopy(raw.get("observed", []))
        data_out = raw.get("data", data)
        loaded_matches = identity_known and loaded == expected_loaded
        data_matches = data_out == data_baseline
        result = verify.classify(observed=observed, expected=expected_observed,
                                 loaded_matches=loaded_matches, clean=clean, data_matches=data_matches,
                                 reused_calls=reused, identity_known=identity_known, pending_effect=pending)
        if baseline_failure is not None and result in ("passed", "failed"):
            result = "reproduced" if verify.json_equal(observed, baseline_failure) else "notReproduced"
        return {"result": result, "observed": observed, "loaded": loaded, "data": data_out,
                "clean": clean, "reusedCalls": reused, "verifiedBy": verified_by}

    @staticmethod
    def _sample_record(normalized):
        return {key: normalized[key] for key in
                ("result", "observed", "loaded", "data", "clean", "reusedCalls", "verifiedBy")}

    def _run_check(self, check, state, data, data_baseline, role, consume_budget=True):
        raw = self.evaluator({"state": state, "data": data, "checkRef": check["id"], "role": role}) or {}
        self.dispatch_count += 1
        if consume_budget:
            self.remaining_checks -= 1
        exec_id = self._next_exec()
        baseline_failure = check["baselineFailure"]["observed"] if role == "baseline" else None
        samples_raw = raw.get("samples") if isinstance(raw.get("samples"), list) else None
        if samples_raw:
            records = []
            for item in samples_raw:
                records.append(self._normalize(item, state, data, state, data_baseline,
                                               check["expected"], None))
            results = [item["result"] for item in records]
            chosen = dict(records[0])
            chosen["result"] = results[0] if len(set(results)) == 1 else "inconclusive"
            chosen["samples"] = [self._sample_record(item) for item in records]
        else:
            chosen = self._normalize(raw, state, data, state, data_baseline,
                                     check["expected"], baseline_failure)
        return exec_id, chosen

    # --------------------------------------------------------------- methods
    def _task_observe(self, params, subject):
        task_id = params["taskId"]
        if task_id != self.view["taskId"]:
            return self._error("not-found", f"unknown task: {task_id}")
        since = params.get("since")
        if since is not None:
            number = int(since.split("-")[1])
            if number > self.cursor_num:
                return self._error("event-gap", "since is ahead of the event log")
            if number < self.cursor_num - 2:
                return self._error("observe-expired", "since precedes the retained event window")
        result = deepcopy(self.view)
        result["revision"] = self.revision
        result["leaseEpoch"] = self.lease_epoch
        result["remainingChecks"] = self.remaining_checks
        result["nextCursor"] = f"evt-{self.cursor_num}"
        if since is not None and int(since.split("-")[1]) < self.cursor_num:
            result["changes"] = [{"kind": "event", "summary": f"changes after {since} through evt-{self.cursor_num}"}]
        return self._ok("task.observe", result)

    def _task_run(self, params, subject):
        runtime = params["runtime"]
        caps = self.contract["capabilities"]
        if runtime not in caps["runtimes"]:
            return self._error("unsupported-capability", f"unsupported runtime: {runtime}")
        check = self.contract["checks"].get(params["checkRef"])
        if check is None:
            return self._error("unknown-trusted-check", f"unknown checkRef: {params['checkRef']}")
        if params["dataBaseline"] not in check["data"]:
            return self._error("invalid-request", f"unknown data baseline: {params['dataBaseline']}")
        if "sources" in params:
            for state, source in params["sources"].items():
                self.sources[state] = source
            self.custom_sources = True
        task_id = params["taskId"]
        if task_id != self.view["taskId"]:
            sample = deepcopy(self.contract["samples"]["handoverView"])
            sample["taskId"] = task_id
            sample["goal"] = params.get("goal") or sample["goal"]
            self.view = sample
            self.revision = 0
            self.lease_epoch = 1
            self.holder = subject
            self.grants[subject] = ["read", "write"]
            self.cursor_num = 88
            self.execution_log = []
        elif params.get("goal"):
            self.view["goal"] = params["goal"]
        data_baseline = params["dataBaseline"]
        self.view["checkRef"] = check["id"]
        self.view["data"] = {"beforeTrigger": data_baseline, "current": "D1"}
        self.remaining_checks = params["maxExecutions"]

        exec_id, base = self._run_check(check, check["baseline"], data_baseline, data_baseline,
                                        "baseline", consume_budget=False)
        self.execution_log.append({
            "executionId": exec_id, "role": "baseline", "candidate": None,
            "state": check["baseline"], "loaded": base["loaded"], "data": base["data"],
            "result": base["result"], "observed": base["observed"], "clean": base["clean"],
            "reusedCalls": base["reusedCalls"], "exitCode": 0,
            "outputDigest": verify.sha256_hex(verify.canonical_json(base["observed"])),
        })
        self.revision += 1
        cursor = self._advance_cursor()
        result = {"taskId": task_id, "revision": self.revision, "leaseEpoch": self.lease_epoch,
                  "executionId": exec_id, "status": "accepted", "cursor": cursor,
                  "remainingChecks": self.remaining_checks, "checkRef": check["id"],
                  "dataBaseline": data_baseline, "maxExecutions": params["maxExecutions"]}
        return self._ok("task.run", result)

    def _case_capture(self, params, subject):
        exec_id = params["executionId"]
        record = next((item for item in self.execution_log if item["executionId"] == exec_id), None)
        if record is None:
            return self._error("not-found", f"unknown execution: {exec_id}")
        self.revision += 1
        cursor = self._advance_cursor()
        result = {"caseId": params["caseId"], "executionId": exec_id, "capture": "restorable",
                  "triggerInput": {"workspace": record["state"], "data": record["data"],
                                   "checkRef": self.view["checkRef"]},
                  "cursor": cursor}
        return self._ok("case.capture", result)

    def _case_try(self, params, subject):
        if params["caseId"] != self.view["caseId"]:
            return self._error("not-found", f"unknown case: {params['caseId']}")
        check = self.contract["checks"][self.view["checkRef"]]
        candidate = params["candidate"]
        if candidate not in check["candidates"]:
            return self._error("not-found", f"unknown candidate: {candidate}")
        require_live = bool(params.get("requireLive", False))
        if require_live and not self.contract["capabilities"]["capabilities"].get("liveFork"):
            return self._error("unsupported-capability", "live state is not supported")
        if self.remaining_checks <= 0:
            return self._error("budget-exhausted", "no remaining check budget")
        self.trial_counter += 1
        trial_id = f"trial-{self.trial_counter:02d}"
        self.trials.add(trial_id)
        self.revision += 1
        cursor = self._advance_cursor()
        result = {"trialId": trial_id, "environmentId": f"env-{self.trial_counter:02d}",
                  "state": candidate, "leaseEpoch": self.lease_epoch, "revision": self.revision,
                  "cursor": cursor, "requireLive": require_live}
        return self._ok("case.try", result)

    def _case_compare(self, params, subject):
        caps = self.contract["capabilities"]
        check = self.contract["checks"].get(params["checkRef"])
        if check is None:
            return self._error("unknown-trusted-check", f"unknown checkRef: {params['checkRef']}")
        for item in params["vary"]:
            if item not in caps["vary"]:
                return self._error("unsupported-capability", f"unsupported vary item: {item}")
        if params["caseId"] != self.view["caseId"]:
            return self._error("not-found", f"unknown case: {params['caseId']}")
        for candidate in params["candidates"]:
            if candidate not in check["candidates"]:
                return self._error("not-found", f"unknown candidate: {candidate}")
        data_baseline = params["dataBaseline"]
        if data_baseline not in check["data"]:
            return self._error("invalid-request", f"unknown data baseline: {data_baseline}")
        if self.remaining_checks <= 0:
            return self._error("budget-exhausted", "no remaining check budget")

        available = min(params["maxExecutions"], self.remaining_checks)
        used = 0
        executions = []

        exec_id, base = self._run_check(check, check["baseline"], data_baseline, data_baseline, "baseline")
        available -= 1
        used += 1
        baseline = {"state": check["baseline"], "loaded": base["loaded"], "data": base["data"],
                    "result": base["result"], "observed": base["observed"], "executionId": exec_id,
                    "clean": base["clean"], "reusedCalls": base["reusedCalls"],
                    "verifiedBy": base["verifiedBy"]}
        executions.append({"executionId": exec_id, "role": "baseline", "candidate": None,
                           "state": check["baseline"], "loaded": base["loaded"], "data": base["data"],
                           "result": base["result"], "exitCode": 0,
                           "outputDigest": verify.sha256_hex(verify.canonical_json(base["observed"])),
                           "clean": base["clean"], "reusedCalls": base["reusedCalls"]})

        reproduced = baseline["result"] == "reproduced"
        trials = []
        for candidate in params["candidates"]:
            if not reproduced:
                reason = "baseline-not-reproduced" if baseline["result"] == "notReproduced" else "baseline-not-valid"
                trials.append({"state": candidate, "loaded": None, "data": data_baseline,
                               "result": "notRun", "reason": reason})
                continue
            if available <= 0:
                trials.append({"state": candidate, "loaded": None, "data": data_baseline,
                               "result": "notRun", "reason": "budget"})
                continue
            exec_id, sample = self._run_check(check, candidate, data_baseline, data_baseline, "trial")
            available -= 1
            used += 1
            trial = {"state": candidate, "loaded": sample["loaded"], "data": sample["data"],
                     "result": sample["result"], "observed": sample["observed"], "executionId": exec_id,
                     "clean": sample["clean"], "reusedCalls": sample["reusedCalls"],
                     "verifiedBy": sample["verifiedBy"]}
            if sample.get("samples"):
                trial["samples"] = sample["samples"]
            trials.append(trial)
            executions.append({"executionId": exec_id, "role": "trial", "candidate": candidate,
                               "state": candidate, "loaded": sample["loaded"], "data": sample["data"],
                               "result": sample["result"], "exitCode": 0,
                               "outputDigest": verify.sha256_hex(verify.canonical_json(sample["observed"])),
                               "clean": sample["clean"], "reusedCalls": sample["reusedCalls"]})

        conditions = {"stale-service", "continued", "different-environment", "unknown", "reconcile"}
        if baseline["result"] in conditions or baseline["result"] == "inconclusive":
            outcome = "differentConditions"
        elif baseline["result"] == "notReproduced":
            outcome = "notReproduced"
        elif any(trial["result"] in conditions for trial in trials):
            outcome = "differentConditions"
        elif any(trial["result"] in ("inconclusive", "notRun") for trial in trials):
            outcome = "inconclusive"
        else:
            outcome = "compared"

        next_actions = []
        if reproduced:
            for trial in trials:
                if trial["result"] == "passed":
                    next_actions.append({"action": "check-composed-state", "candidate": trial["state"],
                                         "requiresBudget": True})
            for trial in trials:
                if trial["result"] == "notRun":
                    next_actions.append({"action": "continue-compare", "candidate": trial["state"],
                                         "requiresBudget": True})
                    break

        read_set_complete = all(item["clean"] and item["loaded"] == item["state"] for item in executions)
        receipt = {
            "request": deepcopy(params),
            "outcome": outcome,
            "baseline": baseline,
            "trials": trials,
            "next": next_actions,
            "advance": False,
            "executions": executions,
            "provenance": {"checkRef": check["id"], "caseId": params["caseId"],
                           "candidateSources": {c: c for c in params["candidates"]},
                           "dataSeed": data_baseline, "baselineId": check["baselineId"]},
            "budget": {"maxExecutions": params["maxExecutions"], "usedExecutions": used,
                       "remainingChecks": self.remaining_checks},
            "observation": {"complete": outcome == "compared",
                            "readSetComplete": read_set_complete,
                            "baselineId": check["baselineId"]},
            "revision": self.revision + 1,
        }
        self.revision += 1
        self._advance_cursor()
        return self._ok("case.compare", receipt)

    def _artifact_take(self, params, subject):
        artifact = self.artifact_records.get(params["artifactId"])
        if artifact is None:
            return self._error("not-found", f"unknown artifact: {params['artifactId']}")
        manifest = []
        for item in artifact["files"]:
            payload = item["source"].encode("utf-8")
            manifest.append({"path": item["path"], "digest": hashlib.sha256(payload).hexdigest(),
                             "bytes": len(payload)})
        digest = hashlib.sha256(verify.canonical_json(manifest).encode("utf-8")).hexdigest()
        self.revision += 1
        self._advance_cursor()
        result = {"artifactId": params["artifactId"], "taskId": params["taskId"], "manifest": manifest,
                  "digest": digest, "source": {"taskId": artifact["taskId"], "state": artifact["state"]}}
        return self._ok("artifact.take", result)

    def _task_handover(self, params, subject):
        self.handover_counter += 1
        previous = self.lease_epoch
        self.lease_epoch += 1
        self.revision += 1
        self.holder = "next-token-holder"
        self.grants = {"next-token-holder": list(self.grants.get(subject, ["read", "write"]))}
        self.view["pendingEffects"] = []
        cursor = self._advance_cursor()
        result = {"handoverId": f"handover-{self.handover_counter:02d}",
                  "taskId": params["taskId"], "revision": self.revision,
                  "previousLeaseEpoch": previous, "leaseEpoch": self.lease_epoch,
                  "nextTokenHash": params["nextTokenHash"], "nextCursor": cursor}
        return self._ok("task.handover", result)

    def _task_release(self, params, subject):
        trial_id = params.get("trialId")
        if trial_id is not None and trial_id not in self.trials:
            return self._error("not-found", f"unknown trial: {trial_id}")
        previous = self.lease_epoch
        self.lease_epoch += 1
        self.holder = None
        self.revision += 1
        cursor = self._advance_cursor()
        result = {"taskId": params["taskId"], "revision": self.revision,
                  "previousLeaseEpoch": previous, "leaseEpoch": self.lease_epoch,
                  "released": True, "nextCursor": cursor}
        if trial_id is not None:
            result["trialId"] = trial_id
        return self._ok("task.release", result)


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    subject = "agent-a"
    if argv:
        if len(argv) == 2 and argv[0] == "--subject":
            subject = argv[1]
        else:
            raise SystemExit("usage: mock_service.py [--subject NAME]")
    service = MockService(subject=subject)
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            request = json.loads(line)
        except json.JSONDecodeError:
            response = service._error("invalid-request", "request line is not valid JSON")
        else:
            response = service.handle(request)
        sys.stdout.write(json.dumps(response, ensure_ascii=True, separators=(",", ":")) + "\n")
        sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
