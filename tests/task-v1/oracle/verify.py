# SPDX-License-Identifier: GPL-2.0-or-later
"""Offline validator for the Chrix task-v1 contract and vectors (stdlib only).

This module is the independent checker for tests/task-v1/oracle/{contract,vectors}.json.
It is not a server and does not start a machine, a network socket or a worker.
The mock service in mock_service.py and tests/task-v1/test_contract.py import the
schema validator and the classification helpers from here so the contract text,
the vectors and the in-memory service share one interpretation.
"""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent


class ContractError(ValueError):
    """Raised when the contract or a vector violates a contract invariant."""


def need(condition, message):
    if not condition:
        raise ContractError(message)


def _unique_pairs(pairs):
    obj = {}
    for key, value in pairs:
        need(key not in obj, f"duplicate JSON key: {key}")
        obj[key] = value
    return obj


def _reject_constant(text):
    raise ContractError(f"non-finite JSON number: {text}")


def load_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8"),
                      object_pairs_hook=_unique_pairs, parse_constant=_reject_constant)


def load_contract():
    return load_json(HERE / "contract.json")


def load_vectors():
    return load_json(HERE / "vectors.json")


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def canonical_json(value) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


def canonical_digest(value) -> str:
    return sha256_hex(canonical_json(value))


def type_name(value) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, int):
        return "integer"
    if isinstance(value, float):
        return "number"
    if isinstance(value, str):
        return "string"
    if isinstance(value, list):
        return "array"
    if isinstance(value, dict):
        return "object"
    return type(value).__name__


def json_equal(a, b) -> bool:
    """JSON equality: bool is not a number, 1 == 1.0."""
    if isinstance(a, bool) or isinstance(b, bool):
        return isinstance(a, bool) and isinstance(b, bool) and a == b
    if isinstance(a, (int, float)) and isinstance(b, (int, float)):
        return a == b
    if type(a) is not type(b):
        return False
    if isinstance(a, list):
        return len(a) == len(b) and all(json_equal(x, y) for x, y in zip(a, b))
    if isinstance(a, dict):
        return set(a) == set(b) and all(json_equal(a[k], b[k]) for k in a)
    return a == b


def _type_matches(value, expected: str) -> bool:
    if expected == "null":
        return value is None
    if expected == "boolean":
        return isinstance(value, bool)
    if expected == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if expected == "string":
        return isinstance(value, str)
    if expected == "array":
        return isinstance(value, list)
    if expected == "object":
        return isinstance(value, dict)
    return False


def _short(value, limit: int = 80) -> str:
    text = repr(value)
    return text if len(text) <= limit else text[: limit - 3] + "..."


class SchemaValidator:
    """JSON Schema draft-07 subset validator sufficient for contract.json."""

    def __init__(self, root):
        self.root = root
        self._ref_cache = {}

    def pointer(self, ref):
        if ref in self._ref_cache:
            return self._ref_cache[ref]
        need(isinstance(ref, str) and ref.startswith("#"), f"only local $ref supported, got {ref!r}")
        node = self.root
        for raw in ref[2:].split("/") if ref != "#" else []:
            token = raw.replace("~1", "/").replace("~0", "~")
            if isinstance(node, list):
                need(token.isdigit() and int(token) < len(node), f"$ref {ref!r}: bad list index {token!r}")
                node = node[int(token)]
            elif isinstance(node, dict):
                need(token in node, f"$ref {ref!r}: missing {token!r}")
                node = node[token]
            else:
                raise ContractError(f"$ref {ref!r}: cannot descend into {type(node).__name__}")
        self._ref_cache[ref] = node
        return node

    def resolve(self, schema):
        seen = set()
        while isinstance(schema, dict) and "$ref" in schema:
            ref = schema["$ref"]
            need(ref not in seen, f"cyclic $ref {ref!r}")
            seen.add(ref)
            target = self.pointer(ref)
            if len(schema) == 1:
                schema = target
            else:
                merged = dict(target)
                merged.update({k: v for k, v in schema.items() if k != "$ref"})
                schema = merged
        return schema

    def validate(self, instance, schema, path: str = "$"):
        errors = []
        self._check(instance, schema, path, errors, 0)
        return errors

    def is_valid(self, instance, schema) -> bool:
        return not self.validate(instance, schema)

    def _check(self, value, schema, path, errors, depth):
        if depth > 64:
            errors.append(f"{path}: schema nesting too deep")
            return
        if schema is True or schema is None:
            return
        if schema is False:
            errors.append(f"{path}: no value allowed here, got {_short(value)}")
            return
        need(isinstance(schema, dict), f"{path}: invalid schema node {type(schema).__name__}")
        schema = self.resolve(schema)
        if schema is True:
            return
        need(isinstance(schema, dict), f"{path}: invalid schema node after $ref")
        if "type" in schema:
            expected = schema["type"]
            allowed = expected if isinstance(expected, list) else [expected]
            if not any(_type_matches(value, t) for t in allowed):
                errors.append(f"{path}: expected {'/'.join(allowed)}, got {type_name(value)} ({_short(value)})")
                return
        if "const" in schema and not json_equal(value, schema["const"]):
            errors.append(f"{path}: expected const {_short(schema['const'])}, got {_short(value)}")
        if "enum" in schema and not any(json_equal(value, option) for option in schema["enum"]):
            errors.append(f"{path}: {_short(value)} not in enum {_short(schema['enum'], 120)}")
        if isinstance(value, str):
            if "minLength" in schema and len(value) < schema["minLength"]:
                errors.append(f"{path}: string length {len(value)} < minLength {schema['minLength']}")
            if "maxLength" in schema and len(value) > schema["maxLength"]:
                errors.append(f"{path}: string length {len(value)} > maxLength {schema['maxLength']}")
            if "pattern" in schema and re.search(schema["pattern"], value) is None:
                errors.append(f"{path}: {_short(value)} does not match pattern {schema['pattern']!r}")
        elif isinstance(value, (int, float)) and not isinstance(value, bool):
            if "minimum" in schema and value < schema["minimum"]:
                errors.append(f"{path}: {value} < minimum {schema['minimum']}")
            if "maximum" in schema and value > schema["maximum"]:
                errors.append(f"{path}: {value} > maximum {schema['maximum']}")
        elif isinstance(value, list):
            if "minItems" in schema and len(value) < schema["minItems"]:
                errors.append(f"{path}: array length {len(value)} < minItems {schema['minItems']}")
            if "maxItems" in schema and len(value) > schema["maxItems"]:
                errors.append(f"{path}: array length {len(value)} > maxItems {schema['maxItems']}")
            if schema.get("uniqueItems"):
                for i in range(len(value)):
                    for j in range(i + 1, len(value)):
                        if json_equal(value[i], value[j]):
                            errors.append(f"{path}[{j}]: duplicate item (uniqueItems)")
                            break
            items = schema.get("items")
            if isinstance(items, dict) or isinstance(items, bool):
                for i, item in enumerate(value):
                    self._check(item, items, f"{path}[{i}]", errors, depth + 1)
        elif isinstance(value, dict):
            props = schema.get("properties") or {}
            required = schema.get("required") or []
            for key in required:
                if key not in value:
                    errors.append(f"{path}: missing required property {key!r}")
            additional = schema.get("additionalProperties", True)
            for key, item in value.items():
                if key in props:
                    self._check(item, props[key], f"{path}.{key}", errors, depth + 1)
                elif additional is False:
                    errors.append(f"{path}: unexpected property {key!r}")
                elif isinstance(additional, dict):
                    self._check(item, additional, f"{path}.{key}", errors, depth + 1)
        if "allOf" in schema:
            for sub in schema["allOf"]:
                self._check(value, sub, path, errors, depth + 1)
        if "anyOf" in schema:
            if not any(not self.validate(value, sub) for sub in schema["anyOf"]):
                errors.append(f"{path}: matches none of anyOf ({len(schema['anyOf'])} branches)")
        if "oneOf" in schema:
            matches = sum(1 for sub in schema["oneOf"] if not self.validate(value, sub))
            if matches != 1:
                errors.append(f"{path}: matches {matches} of oneOf branches (expected exactly 1)")
        if "not" in schema:
            if not self.validate(value, schema["not"]):
                errors.append(f"{path}: value must not match 'not' schema")
        if "if" in schema:
            if not self.validate(value, schema["if"]):
                if "then" in schema:
                    self._check(value, schema["then"], path, errors, depth + 1)
            elif "else" in schema:
                self._check(value, schema["else"], path, errors, depth + 1)


def _validator(contract):
    return SchemaValidator(contract)


def validate_request(request, contract=None):
    contract = contract or load_contract()
    return _validator(contract).validate(request, contract["definitions"]["Request"])


def validate_params(method, params, contract=None):
    contract = contract or load_contract()
    spec = contract["methods"].get(method)
    need(spec is not None, f"unknown method: {method!r}")
    return _validator(contract).validate(params, spec["request"])


def validate_result(method, result, contract=None):
    contract = contract or load_contract()
    spec = contract["methods"].get(method)
    need(spec is not None, f"unknown method: {method!r}")
    return _validator(contract).validate(result, spec["result"])


def validate_error_response(response, contract=None):
    contract = contract or load_contract()
    return _validator(contract).validate(response, contract["definitions"]["ErrorResponse"])


def validate_success_response(method, response, contract=None):
    contract = contract or load_contract()
    errors = _validator(contract).validate(response, contract["definitions"]["SuccessResponse"])
    if errors:
        return errors
    return validate_result(method, response["result"], contract)


def validate_definition(name, value, contract=None):
    contract = contract or load_contract()
    need(name in contract["definitions"], f"unknown definition: {name!r}")
    return _validator(contract).validate(value, {"$ref": f"#/definitions/{name}"})


def classify(*, observed, expected, loaded_matches, clean, data_matches,
             reused_calls, identity_known, pending_effect) -> str:
    """Contract classification precedence (see classification.rules in contract.json)."""
    if pending_effect:
        return "reconcile"
    if not identity_known:
        return "unknown"
    if not loaded_matches:
        return "stale-service"
    if reused_calls and reused_calls > 0:
        return "continued"
    if not clean or not data_matches:
        return "different-environment"
    return "passed" if json_equal(observed, expected) else "failed"


def classify_sample(sample) -> str:
    return classify(
        observed=sample["observed"],
        expected=sample["expected"],
        loaded_matches=sample["loadedMatches"],
        clean=sample["clean"],
        data_matches=sample["dataMatches"],
        reused_calls=sample["reusedCalls"],
        identity_known=sample["identityKnown"],
        pending_effect=sample["pendingEffect"],
    )


PLAN_COMPARE_REQUEST = {
    "method": "case.compare",
    "params": {
        "taskId": "orders-7",
        "leaseEpoch": 4,
        "expectedRevision": 42,
        "requestId": "orders-check-01",
        "caseId": "orders-null",
        "candidates": ["S1", "S2"],
        "vary": ["source"],
        "dataBaseline": "D0",
        "checkRef": "prices-v1",
        "maxExecutions": 3,
    },
}

PLAN_COMPARE_SUMMARY = {
    "baseline": {"state": "S0", "loaded": "S0", "data": "D0", "result": "reproduced", "observed": [None, 75]},
    "trials": [
        {"state": "S1", "loaded": "S1", "data": "D0", "result": "passed"},
        {"state": "S2", "loaded": "S2", "data": "D0", "result": "failed"},
    ],
    "next": [{"action": "check-composed-state", "candidate": "S1", "requiresBudget": True}],
    "advance": False,
}

PLAN_HANDOVER_VIEW = {
    "taskId": "orders-7",
    "revision": 42,
    "leaseEpoch": 4,
    "goal": "只修复空折扣订单的应付额，交付源码补丁",
    "caseId": "orders-null",
    "checkRef": "prices-v1",
    "workspace": "S1",
    "service": {"loaded": "S0", "verifiedBy": "controlled-launch"},
    "data": {"beforeTrigger": "D0", "current": "D1"},
    "candidates": ["S1", "S2"],
    "remainingChecks": 3,
    "pendingEffects": [],
    "egress": "blocked",
    "actions": ["case.compare", "inspect-diff"],
    "nextCursor": "evt-88",
}


def project_summary(receipt):
    """Project a full CaseCompareReceipt onto the plan business summary shape."""
    baseline = {k: receipt["baseline"][k] for k in ("state", "loaded", "data", "result")}
    if "observed" in receipt["baseline"]:
        baseline["observed"] = receipt["baseline"]["observed"]
    trials = [{k: trial[k] for k in ("state", "loaded", "data", "result")} for trial in receipt["trials"]]
    return {"baseline": baseline, "trials": trials,
            "next": receipt["next"], "advance": receipt["advance"]}


def dotted(value, path: str):
    current = value
    for part in path.split("."):
        if isinstance(current, list):
            need(part.isdigit() and int(part) < len(current), f"bad path {path!r}: index {part!r}")
            current = current[int(part)]
        elif isinstance(current, dict):
            need(part in current, f"bad path {path!r}: missing {part!r}")
            current = current[part]
        else:
            raise ContractError(f"bad path {path!r}: cannot descend into {type(current).__name__}")
    return current


def run_order_query(sql: str, schema: str, seed_rows):
    """Independent in-memory execution used only to cross-check the six locked vectors."""
    db = sqlite3.connect(":memory:")
    try:
        db.executescript(schema)
        db.executemany("INSERT INTO orders VALUES (?,?,?)", seed_rows)
        rows = db.execute(sql).fetchall()
        return [row[0] for row in rows]
    finally:
        db.close()


def verify_contract(contract):
    need(contract.get("api") == "chrix-task", "api name")
    need(contract.get("version") == 1, "api version")
    need(contract.get("status") == "draft", "draft status")
    envelope = contract["envelope"]
    need(set(envelope) >= {"request", "success", "failure", "responseRule", "errorIsPreDispatch", "allParamsHaveTaskId", "writeGuard"},
         "envelope keys")
    need(envelope["request"] == {"method": "string", "params": "object"}, "request envelope shape")
    need(envelope["success"] == {"ok": True, "result": "object"}, "success envelope shape")
    need(envelope["failure"] == {"ok": False, "error": {"code": "ErrorCode", "message": "string"}}, "failure envelope shape")

    v = _validator(contract)
    definitions = contract["definitions"]
    # Every local $ref in the contract must resolve.
    def walk(node):
        if isinstance(node, dict):
            if "$ref" in node:
                v.pointer(node["$ref"])
            for item in node.values():
                walk(item)
        elif isinstance(node, list):
            for item in node:
                walk(item)
    walk(contract)

    errors = contract["errors"]
    need(set(errors) == set(definitions["ErrorCode"]["enum"]), "error catalog must match ErrorCode enum")
    need(all(isinstance(text, str) and text for text in errors.values()), "error catalog descriptions")

    methods = contract["methods"]
    expected_methods = {"task.run", "task.observe", "case.capture", "case.try",
                        "case.compare", "artifact.take", "task.handover", "task.release"}
    need(set(methods) == expected_methods, "method inventory must be the eight task-v1 methods")
    used_errors = set()
    for name, spec in methods.items():
        need(isinstance(spec.get("summary"), str) and spec["summary"], f"{name}: summary")
        need(spec["request"].get("$ref", "").startswith("#/definitions/"), f"{name}: request ref")
        need(spec["result"].get("$ref", "").startswith("#/definitions/"), f"{name}: result ref")
        v.pointer(spec["request"]["$ref"])
        v.pointer(spec["result"]["$ref"])
        params_name = spec["request"]["$ref"].split("/")[-1]
        result_name = spec["result"]["$ref"].split("/")[-1]
        need(params_name in definitions and result_name in definitions, f"{name}: missing definition")
        required = definitions[params_name].get("required", [])
        need("taskId" in required, f"{name}: every params object must require taskId")
        guards = spec.get("guards")
        need(isinstance(guards, dict) and set(guards) == {"requestId", "trustedCheck", "leaseEpoch", "revision", "grant", "dedupe"},
             f"{name}: guard keys")
        need(isinstance(guards["requestId"], bool) and isinstance(guards["trustedCheck"], bool) and isinstance(guards["dedupe"], bool),
             f"{name}: boolean guards")
        need(guards["leaseEpoch"] in {"never", "always"}, f"{name}: lease guard")
        need(guards["revision"] in {"never", "always"}, f"{name}: revision guard")
        need(guards["grant"] in {None, "read", "write"}, f"{name}: grant guard")
        if guards["requestId"]:
            need("requestId" in required, f"{name}: requestId guard requires requestId")
        if guards["trustedCheck"]:
            need("checkRef" in required, f"{name}: trusted check guard requires checkRef")
        if guards["leaseEpoch"] == "always":
            need("leaseEpoch" in required and "expectedRevision" in required, f"{name}: lease/revision guard fields")
        if guards["revision"] == "always":
            need("expectedRevision" in required, f"{name}: revision guard requires expectedRevision")
        for code in spec["errors"]:
            need(code in errors, f"{name}: unknown error code {code!r}")
            used_errors.add(code)
    need(used_errors == set(errors), "every catalog error must be referenced by a method")
    for name in ("case.capture", "case.try", "case.compare", "artifact.take", "task.handover", "task.release"):
        need(methods[name]["guards"]["requestId"] is True, f"{name} must require requestId")
        need(methods[name]["guards"]["leaseEpoch"] == "always", f"{name} must be lease guarded")
        need(methods[name]["guards"]["revision"] == "always", f"{name} must be revision guarded")
    need(methods["task.run"]["guards"]["requestId"] is True, "task.run must require requestId")
    need(methods["task.run"]["guards"]["leaseEpoch"] == "never" and methods["task.run"]["guards"]["revision"] == "never",
         "task.run must not require leaseEpoch/expectedRevision")
    run_required = definitions[methods["task.run"]["request"]["$ref"].split("/")[-1]]["required"]
    for field in ("runtime", "checkRef", "dataBaseline", "maxExecutions"):
        need(field in run_required, f"task.run must require {field}")
    need(methods["task.observe"]["guards"]["requestId"] is False, "task.observe must not require requestId")
    need(methods["task.observe"]["guards"]["leaseEpoch"] == "never" and methods["task.observe"]["guards"]["revision"] == "never",
         "task.observe must not be lease/revision guarded")
    for name in ("task.run", "case.compare"):
        need(methods[name]["guards"]["trustedCheck"] is True, f"{name} must require a trusted check")

    checks = contract["checks"]
    need("prices-v1" in checks, "prices-v1 check")
    for check_id, check in checks.items():
        need(check["id"] == check_id, f"check id {check_id}")
        need(check["trusted"] is True, f"check {check_id} must be trusted")
        need(check["baseline"] in check["sourceStates"], f"check {check_id} baseline")
        need(set(check["candidates"]) <= set(check["sourceStates"]) and check["candidates"], f"check {check_id} candidates")
        need(set(check["data"]) == {"D0", "D1"}, f"check {check_id} data")
        need(check["expected"] != check["baselineFailure"]["observed"], f"check {check_id} expected/failure distinct")
        need(isinstance(check["baselineId"], str) and check["baselineId"], f"check {check_id} baselineId")

    samples = contract["samples"]
    need(samples["compareRequest"] == PLAN_COMPARE_REQUEST, "compareRequest must match the plan sample")
    need(samples["compareSummary"] == PLAN_COMPARE_SUMMARY, "compareSummary must match the plan sample")
    need(samples["handoverView"] == PLAN_HANDOVER_VIEW, "handoverView must match the plan sample")
    need(not validate_request(samples["compareRequest"], contract), "compareRequest envelope")
    need(samples["compareRequest"]["method"] == "case.compare", "compareRequest method")
    need(not validate_params("case.compare", samples["compareRequest"]["params"], contract), "compareRequest params")
    need(not validate_definition("CaseCompareSummary", samples["compareSummary"], contract), "compareSummary schema")
    need(not validate_definition("TaskView", samples["handoverView"], contract), "handoverView schema")
    need(samples["capabilities"] == contract["capabilities"], "capabilities sample")
    need(not validate_definition("CapabilitiesResult", samples["capabilities"], contract), "capabilities schema")
    need(set(samples["capabilities"]["methods"]) == set(methods), "capability method inventory")
    for sample_name in ("compareRequest", "compareSummary", "handoverView", "capabilities"):
        need(sample_name in samples, f"sample {sample_name}")

    classification = contract["classification"]
    need(classification["precedence"][0] == "reconcile" and classification["precedence"][1] == "unknown"
         and classification["precedence"][2] == "stale-service" and classification["precedence"][3] == "continued"
         and classification["precedence"][4] == "different-environment", "classification precedence")
    need(classification["scriptReuse"]["resumedIsCurrentVerification"] is False, "script reuse rule")
    need(classification["advance"]["always"] is False, "advance must always be false")

    runner = contract["fixtureRunner"]
    for key in ("stdin", "stdout", "errorStdout"):
        need(runner[key].get("$ref", "").startswith("#/definitions/"), f"runner {key} ref")
    need(runner["entry"] == "tests/task-v1/fixture/runner.py", "runner entry path")
    return v


def verify_vectors(contract, vectors):
    need(vectors.get("schemaVersion") == 1, "vectors schemaVersion")
    orders = vectors["orders"]
    sources = orders["sources"]
    seeds = orders["seeds"]
    expected = orders["expected"]
    baseline_failure = orders["baselineFailure"]
    need(set(sources) == {"S0", "S1", "S2"}, "order sources S0/S1/S2")
    need(set(seeds) == {"D0", "D1"}, "order seeds D0/D1")
    need(expected == [100, 75] and baseline_failure == [None, 75], "order expected/failure values")

    grid = orders["grid"]
    seen = set()
    matrix = {}
    for cell in grid:
        state, data = cell["state"], cell["data"]
        need(state in sources and data in seeds, f"grid cell {state}/{data}")
        need((state, data) not in seen, f"duplicate grid cell {state}/{data}")
        seen.add((state, data))
        sql = sources[state]
        need(cell["loaded"] == sha256_hex(sql), f"grid {state}/{data} loaded digest")
        observed = run_order_query(sql, orders["schema"], seeds[data])
        need(json_equal(observed, cell["observed"]), f"grid {state}/{data} observed {observed!r} != vector")
        want = "passed" if json_equal(observed, expected) else "failed"
        need(cell["result"] == want, f"grid {state}/{data} result")
        matrix[(state, data)] = cell["result"]
    need(seen == {(s, d) for s in sources for d in seeds}, "grid must cover the whole 3x2 matrix")
    need(matrix == {
        ("S0", "D0"): "failed", ("S0", "D1"): "passed",
        ("S1", "D0"): "passed", ("S1", "D1"): "passed",
        ("S2", "D0"): "failed", ("S2", "D1"): "passed",
    }, "six-grid verdicts must match the plan table")
    check = contract["checks"]["prices-v1"]
    need(check["expected"] == expected and check["baselineFailure"]["observed"] == baseline_failure, "check values lock orders")
    need(check["baseline"] == "S0" and check["candidates"] == ["S1", "S2"], "check states lock orders")
    need(check["sourceStates"] == ["S0", "S1", "S2"], "check source states")

    v = _validator(contract)
    definitions = contract["definitions"]
    request_ids = set()
    for req in vectors["requests"]:
        rid = req["id"]
        need(rid not in request_ids, f"duplicate request vector id {rid}")
        request_ids.add(rid)
        method, params = req["method"], req["params"]
        need(method in contract["methods"], f"{rid}: unknown method {method}")
        need(not validate_request({"method": method, "params": params}, contract), f"{rid}: request envelope")
        errors = validate_params(method, params, contract)
        need(not errors, f"{rid}: request params invalid: {errors[:3]}")
        expect = req["expect"]
        need(expect["result"] in definitions, f"{rid}: result definition {expect['result']}")
        need(expect["result"] == contract["methods"][method]["result"]["$ref"].split("/")[-1], f"{rid}: result definition mismatch")
        need(isinstance(expect.get("dispatchDelta"), int) and expect["dispatchDelta"] >= 0, f"{rid}: dispatchDelta")
        if "equalsSample" in expect:
            need(expect["equalsSample"] in contract["samples"], f"{rid}: equalsSample")
            need(not validate_definition(expect["result"], contract["samples"][expect["equalsSample"]], contract),
                 f"{rid}: sample does not match result definition")
        if "summarySample" in expect:
            need(expect["summarySample"] in contract["samples"], f"{rid}: summarySample")
        for path in expect.get("checks", {}):
            need(isinstance(path, str) and path, f"{rid}: check path")

    receipt_ids = set()
    for sample in vectors.get("receiptSamples", []):
        rid = sample["id"]
        need(rid not in receipt_ids, f"duplicate receipt sample id {rid}")
        receipt_ids.add(rid)
        method = sample["method"]
        need(method in contract["methods"], f"receipt {rid}: unknown method {method}")
        errors = validate_result(method, sample["result"], contract)
        need(not errors, f"receipt {rid}: invalid result: {errors[:2]}")
        need(any(req["id"] == rid and req["method"] == method for req in vectors["requests"]),
             f"receipt {rid}: no matching request vector")

    error_ids = set()
    for sample in vectors.get("errorSamples", []):
        eid = sample["id"]
        need(eid not in error_ids, f"duplicate error sample id {eid}")
        error_ids.add(eid)
        errors = validate_error_response(sample["response"], contract)
        need(not errors, f"error sample {eid}: {errors[:2]}")
        need(sample["response"]["error"]["code"] == eid, f"error sample {eid}: code mismatch")

    negative_ids = set()
    for neg in vectors["negativeRequests"]:
        nid = neg["id"]
        need(nid not in negative_ids and nid not in request_ids, f"duplicate vector id {nid}")
        negative_ids.add(nid)
        method, params = neg["method"], neg["params"]
        need(method in contract["methods"], f"{nid}: unknown method {method}")
        code = neg["error"]
        need(code in contract["errors"], f"{nid}: unknown error {code}")
        need(code in contract["methods"][method]["errors"], f"{nid}: error {code} not declared on {method}")
        schema_errors = validate_params(method, params, contract)
        if code == "missing-request-id":
            need(not (isinstance(params.get("requestId"), str) and params["requestId"]), f"{nid}: requestId must be absent/empty")
        elif code == "missing-trusted-check":
            need(not (isinstance(params.get("checkRef"), str) and params["checkRef"]), f"{nid}: checkRef must be absent/empty")
        elif code == "invalid-request":
            pass
        else:
            need(not schema_errors, f"{nid}: pre-dispatch error {code} should be reached with a schema-valid request: {schema_errors[:2]}")

    for case in vectors["classification"]:
        need(classify_sample(case["sample"]) == case["result"], f"classification vector {case['id']}")

    reuse = vectors["scriptReuse"]
    for name in ("resumed", "fresh"):
        errors = validate_definition("ScriptReuseReceipt", reuse[name], contract)
        need(not errors, f"scriptReuse {name}: {errors[:2]}")
    need(reuse["resumed"]["reusedCalls"] > 0, "resumed receipt must reuse calls")
    need(reuse["fresh"]["reusedCalls"] == 0, "fresh receipt must not reuse calls")
    resumed_result = classify(
        observed=reuse["resumed"]["value"], expected=reuse["expected"]["freshExpected"],
        loaded_matches=True, clean=True, data_matches=True,
        reused_calls=reuse["resumed"]["reusedCalls"], identity_known=True, pending_effect=False)
    need(resumed_result == "continued", "resumed receipt must classify as continued")
    fresh_result = classify(
        observed=reuse["fresh"]["value"], expected=reuse["expected"]["freshExpected"],
        loaded_matches=True, clean=True, data_matches=True,
        reused_calls=reuse["fresh"]["reusedCalls"], identity_known=True, pending_effect=False)
    need(fresh_result == "passed", "fresh receipt must classify as passed")
    need(reuse["expected"]["resumedClassification"] == "continued", "resumed expected classification")
    need(reuse["expected"]["freshClassification"] == "passed", "fresh expected classification")

    runner_sample = vectors["runner"]
    need(not validate_definition("RunnerInput", runner_sample["input"], contract), "runner input schema")
    need(not validate_definition("RunnerOutput", runner_sample["output"], contract), "runner output schema")
    sample_source = runner_sample["input"]["source"]
    need(runner_sample["output"]["loaded"] == sha256_hex(sample_source), "runner sample loaded digest")
    sample_observed = run_order_query(sample_source, orders["schema"], seeds[runner_sample["input"]["data"]])
    need(json_equal(sample_observed, runner_sample["output"]["observed"]), "runner sample observed")
    return v


def verify_all():
    contract = load_contract()
    vectors = load_vectors()
    verify_contract(contract)
    verify_vectors(contract, vectors)
    return {
        "methods": len(contract["methods"]),
        "errors": len(contract["errors"]),
        "requests": len(vectors["requests"]),
        "receiptSamples": len(vectors.get("receiptSamples", [])),
        "errorSamples": len(vectors.get("errorSamples", [])),
        "negativeRequests": len(vectors["negativeRequests"]),
        "classification": len(vectors["classification"]),
        "orderCells": len(vectors["orders"]["grid"]),
    }


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv:
        raise SystemExit("usage: verify.py")
    try:
        summary = verify_all()
    except ContractError as exc:
        print(f"FAIL task-v1 contract: {exc}", file=sys.stderr)
        return 1
    print("PASS task-v1 contract: "
          f"{summary['methods']} methods, {summary['errors']} errors, "
          f"{summary['requests']} request vectors, {summary['receiptSamples']} receipt samples, "
          f"{summary['errorSamples']} error samples, {summary['negativeRequests']} negative vectors, "
          f"{summary['classification']} classification vectors, {summary['orderCells']} order cells")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
