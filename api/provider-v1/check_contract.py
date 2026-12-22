#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Offline provider contract checks, not a FuFuCode host or chrixd integration test."""

import argparse
import json
import math
import ntpath
from pathlib import Path
from urllib.parse import urljoin

from jsonschema import Draft7Validator, Draft202012Validator, ValidationError, validators
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT7


ROOT = Path(__file__).resolve().parent


def require(condition, message):
    if not condition:
        raise ValueError(message)


def unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, f"duplicate JSON key: {key}")
        result[key] = value
    return result


def load(path):
    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_pairs)


def utf8_limit(validator, limit, value, schema):
    if isinstance(value, str):
        try:
            if len(value.encode("utf-8")) > limit:
                yield ValidationError(f"exceeds {limit} UTF-8 bytes")
        except UnicodeEncodeError:
            yield ValidationError("not valid UTF-8 text")


ProviderValidator = validators.extend(Draft202012Validator, {"x-maxUtf8Bytes": utf8_limit})


def validate_cases(cases, test):
    for case in cases:
        try:
            test(case)
        except Exception as ex:
            raise ValueError(f"{case['id']}: {ex}") from ex
    return len(cases)


def select(input_, rules):
    intent = input_["intent"]
    matches = input_.get("matches", 1)
    if intent == "none":
        rule = "unbound"
    elif input_.get("platform", "windows-x64") != "windows-x64":
        if intent == "selectNew":
            rule = ("nonWindowsOrNonX64BeforeBindingAndFallbackAllowed" if input_.get("fallbackAllowed", False)
                    else "nonWindowsOrNonX64BeforeBindingAndFallbackForbidden")
        else:
            rule = "nonWindowsOrNonX64ForBoundWorkspace"
    elif matches == 0:
        rule = "providerMissingDisabledOrConnectionUnavailableForBoundWorkspace"
    elif matches != 1:
        rule = "multipleProvidersWithSelectedId"
    elif not input_.get("bindingOk", True):
        rule = "missingStaleOrChangedBinding"
    elif not input_.get("projectionSupported", True):
        rule = "projectionUnsupported"
    elif input_.get("writeIsolation", False):
        rule = "effectiveWriteIsolationRequiredForChrix"
    elif input_.get("hostJob", False):
        rule = "hostJobRequiredForChrix"
    elif intent == "fork" and not input_.get("liveFork", True):
        if input_.get("coldSource", False) and input_.get("coldAllowedByLocks", True) and not input_.get("requireLive", False):
            rule = "liveForkMissingBeforeBranchSelectionWithCompatibleColdSource"
        else:
            rule = "liveOnlyStateOrExplicitLiveRequiredOrColdOutsideEffectiveLocks"
    else:
        rule = "guestRouteReady"
    selected = rules[rule]
    return {"route": selected["route"], "reason": selected["reason"]}


def under_view(path, root):
    drive, relative = ntpath.splitdrive(path)
    # Pure paired fixture: the host is responsible for proving real path/lease identity.
    if len(drive) != 2 or drive[1] != ":" or not relative.startswith("\\") or "\0" in path:
        return False
    try:
        return ntpath.normcase(ntpath.commonpath([root, path])) == ntpath.normcase(root)
    except ValueError:
        return False


def launch(input_, shells):
    root = ntpath.normpath(input_["viewRoot"])
    cwd = ntpath.normpath(input_["cwd"])
    actual = ntpath.normpath(input_.get("realCwd", cwd))
    if not under_view(cwd, root) or not under_view(actual, root):
        return {"reason": "cwdOutsideMapping"}
    shell = input_.get("requestedShell")
    program = shells["default"] if shell is None else shells["explicit"].get(shell.strip().lower())
    if program is None:
        return {"reason": "unsupportedShell"}
    relative = ntpath.relpath(cwd, root)
    guest_cwd = input_["guestRoot"] + ("/" + relative.replace("\\", "/") if relative != "." else "")
    return {"argv": [program, shells["arg"], input_["command"]], "cwd": guest_cwd}


def canonical_key(value):
    # Prefix casing and exact structured tuples matter. JSON keeps true distinct from 1.
    if type(value) is float and value.is_integer():
        value = int(value)
    if isinstance(value, dict):
        value = {key: json.loads(canonical_key(item)) for key, item in value.items()}
    return json.dumps(value, sort_keys=True, allow_nan=False, ensure_ascii=False)


def lock_decision(case, key_spec, policy, value_valid, enum_item_valid):
    value = case["value"]
    mode = key_spec["boundMode"]
    bound = {}
    enum_values = None
    state = "free"
    for layer in policy["lockLayers"]:
        record = case.get("layers", {}).get(layer, {"state": "free"})
        if record["state"] == "free":
            continue
        if record["state"] != "bounded":
            state = "locked"
            break
        pending = record.get("bound")
        if not isinstance(pending, dict) or not pending or not pending.keys() <= set(policy["boundModes"][mode]["fields"]):
            state = "locked"
            break
        state = "bounded"
        if mode == "range":
            if any(type(n) not in (int, float) or not math.isfinite(n) for n in pending.values()):
                state = "locked"
                break
            for field, n in pending.items():
                bound[field] = (max if field == "minimum" else min)(bound.get(field, n), n)
            if bound.get("minimum", -math.inf) > bound.get("maximum", math.inf):
                state = "locked"
                break
        else:
            entries = pending["enum"]
            if not isinstance(entries, list) or not entries or not all(enum_item_valid(entry) for entry in entries):
                state = "locked"
                break
            values = {canonical_key(entry) for entry in entries}
            enum_values = values if enum_values is None else values & enum_values
            if not enum_values:
                state = "locked"
                break
    result = {"state": state, "allowed": False}
    if not value_valid(value):
        return {**result, "reason": "invalidValue"}
    if state == "locked":
        return {**result, "reason": "lockDenied"}
    if state == "free":
        return {**result, "allowed": True}
    if mode == "range":
        allowed = value is not None and bound.get("minimum", -math.inf) <= value <= bound.get("maximum", math.inf)
    else:
        values = value if mode == "itemEnum" else [value]
        allowed = all(canonical_key(item) in enum_values for item in values)
    return {**result, "allowed": True} if allowed else {**result, "reason": "lockDenied"}


def check_wire(provider, lock_keys, machine, events, methods):
    wire = provider["machineApi"]
    schemas = machine["components"]["schemas"]
    capabilities = machine["x-chrix-capabilities"]
    require(machine["x-chrix-protocol-major"] == wire["major"], "Machine API major drift")
    require(set(wire["commands"] + wire["workspaceLifecycle"]) <= methods.keys(), "base method removed")
    for method, keys in {
        "exec.run": {"name", "argv", "cwd", "timeoutMs", "executionId", "stdout", "stderr"},
        "exec.cancel": {"name", "executionId"},
        "stream.open": {"direction"},
        "stream.close": {"streamId"},
        "snapshot.fork": {"name", "target", "kind"},
        "port.publish": {"name", "protocol", "hostIp", "hostPort", "guestPort"},
        "events.configure": {"name", "enabled", "writePrefixes", "retentionSeconds"},
        "budget.set": {"name", "limits", "action", "taskId"},
    }.items():
        require(keys <= {p["name"] for p in methods[method]["params"]}, f"{method}: RPC parameter drift")
    for feature in wire["features"].values():
        for cap in feature["capabilities"]:
            require(cap in capabilities, f"unknown SDK capability {cap}")
        for method in feature["methods"]:
            require(method in methods, f"unknown SDK method {method}")
            require(set(feature["capabilities"]) <= set(methods[method]["x-chrix-requires"]), f"{method}: capability drift")
        if kind := feature.get("permissionKind"):
            require(kind in schemas["PermissionReference"]["properties"]["kind"]["enum"], f"unknown policy reference kind {kind}")
    limits = schemas["BudgetLimits"]["properties"]
    names = {key.removeprefix("chrix.budget.") for key in lock_keys if key.startswith("chrix.budget.")}
    require(names == limits.keys() | {"onExceed"}, "budget metrics and lock keys diverged")
    require(lock_keys["chrix.budget.onExceed"]["schema"] == events["definitions"]["EventBudgetAction"], "budget action drift")
    require(lock_keys["chrix.events.retentionSeconds"]["defaultValue"] == events["definitions"]["EventRetentionSeconds"]["default"], "retention default drift")

    receipt = wire["instanceIdReceipt"]
    guard = wire["instanceGuardParam"]
    instance_schema = {"$ref": "#/components/schemas/InstanceId"}
    machine_schema = schemas["Machine"]

    def referenced_schema(ref):
        return schemas[ref["$ref"].rsplit("/", 1)[-1]]

    def correctly_guarded(name):
        method = methods[name]
        params = referenced_schema(method["x-chrix-params-schema"])["properties"]
        return (method.get("x-chrix-instance-bound") is True and params.get(guard) == instance_schema
                and any(p["name"] == guard and p["schema"] == instance_schema for p in method["params"]))

    missing = {"G4": []}
    g4 = missing["G4"]
    instance_guard = machine.get("x-chrix-instance-guard", {})
    if any(instance_guard.get(k) != v for k, v in {"machineKey": "name", "param": guard, "receiptField": receipt,
                                                   "missingCode": -32004, "mismatchCode": -32005}.items()):
        g4.append("instance guard metadata diverged")
    if receipt not in machine_schema.get("required", []) or machine_schema["properties"].get(receipt) != instance_schema:
        g4.append(f"Machine does not require a typed {receipt}")
    for name in ("machine.get", "machine.create", wire["branching"]["forkMethod"], wire["branching"]["restoreMethod"]):
        if methods[name]["result"]["schema"] != {"$ref": "#/components/schemas/Machine"}:
            g4.append(f"{name} does not return the machine identity receipt")
    branch = wire["branching"]
    fork = methods[branch["forkMethod"]]
    kind_schema = next(p["schema"] for p in fork["params"] if p["name"] == "kind")
    if (branch["coldCapability"] not in fork["x-chrix-requires"] or "liveFork" in fork["x-chrix-requires"]
            or not Draft7Validator(machine).evolve(schema=kind_schema).is_valid(branch["coldKind"])):
        g4.append("snapshot.fork does not admit explicit cold kind without liveFork")
    projection = wire["projection"]
    cap = projection["capability"]
    if cap not in capabilities:
        g4.append(f"projection capability {cap} not declared")
    for operation in ("mount", "unmount"):
        method_name = projection[operation + "Method"]
        method = methods.get(method_name)
        if method is None:
            g4.append(f"projection method {method_name} absent")
            continue
        names = {param["name"] for param in method["params"]}
        if cap not in method["x-chrix-requires"] or not set(projection[operation + "ParamsRequiredByProvider"]) <= names:
            g4.append(f"{method_name} parameters or capability drifted")
        if operation == "mount":
            result = referenced_schema(method["result"]["schema"])
            if (not set(projection["mountReceiptFields"]) <= set(result["required"])
                    or result["properties"].get(receipt) != instance_schema):
                g4.append(f"{method_name} receipt no longer pins the instance and roots")
    for gate, names in {"G4": wire["guardedOperations"], **wire["optionalGuardedOperations"]}.items():
        unguarded = [name for name in names if name in methods and not correctly_guarded(name)]
        if unguarded:
            missing.setdefault(gate, []).append(f"typed {guard} absent in {', '.join(unguarded)}")
    return missing


def main():
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument("--require-wire-readiness", action="store_true", help="fail if Machine API does not yet cover P2 prerequisites")
    options = args.parse_args()
    contract = load(ROOT / "contract.json")
    vectors = load(ROOT / "vectors.json")
    provider = contract["x-provider"]
    machine_ref = provider["machineApi"]["openRpc"]
    machine = load(ROOT / machine_ref)
    methods = {entry["name"]: entry for entry in machine["methods"]}
    events = load(ROOT / "../events-v1/schema.json")
    locks = contract["x-lockKeys"]
    policy = contract["x-lockPolicy"]

    ProviderValidator.check_schema(contract)
    registry = Registry().with_resources([
        (contract["$id"], Resource.from_contents(contract)),
        (urljoin(contract["$id"], machine_ref), Resource.from_contents(machine, default_specification=DRAFT7)),
    ])
    validator = ProviderValidator(contract, registry=registry)

    def for_schema(schema):
        return validator.evolve(schema=schema)

    for name, spec in locks.items():
        require(name.startswith(policy["namespace"]), f"invalid namespace: {name}")
        require(spec["boundMode"] in policy["boundModes"], f"invalid bound mode: {name}")
        require(set(spec["valueScopes"]) <= set(policy["valueScopes"]), f"invalid value scope: {name}")
        require(spec["feature"] in provider["machineApi"]["features"], f"unknown feature: {name}")
        ProviderValidator.check_schema(spec["schema"])
        for_schema(spec["schema"]).validate(spec["defaultValue"])
    require(policy["defaultLockState"] == "free" and policy["modelMayWriteLockLayers"] == ["session"], "lock default/scope drift")
    require(len({key.casefold() for key in locks}) == len(locks), "case-insensitive lock key collision")

    def expect_schema(case):
        actual = for_schema(contract["$defs"][case["def"]]).is_valid(case["value"])
        require(actual == case["valid"], f"schema valid={actual}")

    def check_lock(case):
        spec = locks[case["key"]]
        candidate = for_schema(spec["schema"])
        enum_item = (for_schema({"type": "array", "minItems": 1, "maxItems": 1, "allOf": [spec["schema"]]})
                     if spec["boundMode"] == "itemEnum" else candidate)
        expected(case, lock_decision(case, spec, policy, candidate.is_valid,
                                     lambda x: enum_item.is_valid([x]) if spec["boundMode"] == "itemEnum" else enum_item.is_valid(x)))

    def expected(case, result):
        require(result == case["expect"], f"actual={result!r}, expected={case['expect']!r}")

    wire_validator = Draft7Validator(machine)

    def expect_wire(case):
        method = methods[case["method"]]
        schema = method["x-chrix-params-schema"] if case["role"] == "params" else method["result"]["schema"]
        actual = wire_validator.evolve(schema=schema).is_valid(case["value"])
        require(actual == case["valid"], f"{case['method']} {case['role']} valid={actual}")

    rules = {rule["when"]: rule for rule in provider["routingRules"]}
    actual_names = {case["id"] for cases in vectors.values() if isinstance(cases, list) for case in cases}
    require(len(actual_names) == sum(len(cases) for cases in vectors.values() if isinstance(cases, list)), "duplicate test vector id")
    count = validate_cases(vectors["schemaExamples"], expect_schema)
    count += validate_cases(vectors["routes"], lambda case: expected(case, select(case["input"], rules)))
    count += validate_cases(vectors["launches"], lambda case: expected(case, launch(case["input"], provider["guestShells"])))
    count += validate_cases(vectors["lockDecisions"], check_lock)
    count += validate_cases(vectors["wireExamples"], expect_wire)
    missing = check_wire(provider, locks, machine, events, methods)
    print(f"PASS provider v1: {len(locks)} lock definitions, {count} offline vectors; "
          f"{len(vectors['integrationAcceptance'])} integration vectors NOT RUN")
    if not missing["G4"]:
        print("PASS G4 wire shape: instance identity, cold fork and workspace projection")
    for gate, findings in missing.items():
        for finding in findings:
            print(f"PENDING {gate} wire: {finding}")
    if options.require_wire_readiness and missing["G4"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
