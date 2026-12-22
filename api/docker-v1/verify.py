# SPDX-License-Identifier: GPL-2.0-or-later
"""Offline G1 Docker contract lint and vectors. No daemon or Docker CLI is invoked."""
import hashlib
import ipaddress
import json
import re
from pathlib import Path
from urllib.parse import parse_qs, unquote

HERE = Path(__file__).resolve().parent
VERSION = r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
PREFIX = re.compile(r"^/v(" + VERSION + r")(?=/|$)")
PLACEHOLDER = re.compile(r"\{([a-zA-Z]+)\}")


def need(ok, why):
    if not ok:
        raise ValueError(why)


def no_duplicates(pairs):
    obj = {}
    for key, value in pairs:
        need(key not in obj, f"duplicate JSON key: {key}")
        obj[key] = value
    return obj


def read(name):
    return json.loads((HERE / name).read_text(encoding="utf-8"), object_pairs_hook=no_duplicates)


def version(value):
    need(re.fullmatch(VERSION, value), f"invalid API version: {value}")
    return tuple(map(int, value.split(".")))


def compile_route(route, parameter_kinds):
    fragments, last = [], 0
    for item in PLACEHOLDER.finditer(route["path"]):
        fragments.append(re.escape(route["path"][last:item.start()]))
        param = item[1]
        kind = parameter_kinds[param]
        expression = {"segment": r"[^/]+", "dockerImageReference": r".+"}[kind]
        fragments.append(f"(?P<{param}>{expression})")
        last = item.end()
    fragments.append(re.escape(route["path"][last:]))
    return re.compile("".join(fragments))


def validate(contract, route_doc, acceptance, vectors):
    need(all(d["schemaVersion"] == 1 for d in (contract, route_doc, acceptance, vectors)), "schema versions")
    t = contract["transport"]
    need((t["protocol"], t["namedPipeMode"], t["access"]) == ("HTTP/1.1", "messageTypeByteRead", "CurrentUserOnly"), "pipe transport")
    need(not t["machineRpcFraming"] and not t["tcpApiListener"], "Docker must not use Machine RPC or listen on TCP")
    need(t["endpointPrefix"] == "npipe:////./pipe/" and t["pipePrefix"] == "\\\\.\\pipe\\", "local pipe address syntax")
    relay = contract["vsockRelay"]
    need((relay["guestCid"], relay["hostCid"], relay["hostPort"], relay["initiator"]) == (3, 2, 4045, "guestRelay"), "G1a Docker vsock reservation")
    need(not relay["windowsInlet"] and set(relay["bindTo"]) == {"authorizedWorkerInstance", "runGeneration", "relayRole"}, "private relay scope")
    modes = contract["contexts"]
    expected_modes = {
        "engine": ("chrix-engine", "dockerEngine", "guestDockerd", "upstream"),
        "isolated": ("chrix", "dockerIsolated", "chrixd", "allowlist"),
    }
    need(set(modes) == set(expected_modes), "exactly two Docker modes")
    pipe_names = set(t["reservedPipeNames"])
    need({"docker_engine", "chrix-{sid}"} <= pipe_names, "cannot use default or Machine pipes")
    for mode, fields in expected_modes.items():
        row = modes[mode]
        need(tuple(row[k] for k in ("contextName", "capability", "containerStateOwner", "routing")) == fields, mode)
        name = row["pipeName"]
        need(name not in pipe_names and re.fullmatch(r"chrix-[a-z-]+-\{sid\}", name), f"invalid or reused pipe name: {name}")
        pipe_names.add(name)
    registration = contract["contextRegistration"]
    need(set(registration["registeredContexts"]) == {r["contextName"] for r in modes.values()}, "context inventory")
    need(registration["whenDockerDesktopInstalled"] == "preserveCurrentContext"
         and registration["whenDockerDesktopAbsent"] == modes["engine"]["contextName"]
         and not registration["changeDockerEnginePipe"] and not registration["automaticGuestOrModeFallback"], "Desktop coexistence policy")

    negotiation = contract["versionNegotiation"]
    isolated = negotiation["isolated"]
    baseline = negotiation["baseline"]
    need(version(isolated["min"]) <= version(baseline) == version(isolated["max"]), "isolated version range")
    need(baseline == route_doc["referenceApiVersion"] == isolated["unversioned"] == negotiation["engine"]["mustSupport"] == "1.48",
         "Docker v1.48 baseline")
    need(isolated["pingHeaders"]["API-Version"] == isolated["versionFields"]["ApiVersion"] == isolated["max"]
         and isolated["versionFields"]["MinAPIVersion"] == isolated["min"], "ping/version disagreement")
    need(not negotiation["engine"]["filterByIsolatedRoutes"] and not isolated["clampOutOfRange"], "dispatch/version policy")
    need(contract["errors"]["body"]["requiredStringField"] == "message" and not contract["errors"]["headHasBody"], "Docker error envelope")
    rules = contract["errors"]["rules"]
    need((rules["unsupported"]["status"], rules["notFound"]["status"]) == (501, 404), "endpoint and resource errors differ")

    need(route_doc["mode"] == "isolated" and route_doc["unknownRouteError"] in rules, "isolated route dispatch")
    allowed_outputs = {"empty", "json", "text"} | set(contract["streams"])
    stream_upgrade = {name: contract["streams"][name]["upgradeStatus"] for name in ("stdioUpgrade", "buildkitUpgrade")}
    by_id, wire_routes, compiled = {}, set(), []
    for route in route_doc["routes"]:
        rid, method, path, statuses, output = (route[k] for k in ("id", "method", "path", "status", "output"))
        need(rid not in by_id and (method, path) not in wire_routes, f"duplicate route: {rid}")
        need(method in {"GET", "POST", "DELETE", "PUT", "HEAD"} and path.startswith("/") and "?" not in path, rid)
        need(not re.search(r"[{}]", PLACEHOLDER.sub("", path)), f"bad path template: {path}")
        need(output in allowed_outputs and statuses and len(set(statuses)) == len(statuses), f"bad output/status specification: {rid}")
        need(all(s == 101 or 200 <= s < 300 or s == 304 for s in statuses), rid)
        query = set(route.get("query", ()))
        need(not query.intersection(route.get("unsupportedOptions", ())), f"contradictory query options: {rid}")
        for key, since in route.get("querySince", {}).items():
            need(key in query and version(isolated["min"]) <= version(since) <= version(baseline), f"bad query version: {rid}.{key}")
        if method == "HEAD" or set(statuses) & set(route_doc["routeRules"]["emptySuccessBodyStatuses"]):
            need(output == "empty", f"forbidden body: {rid}")
        need((101 in statuses) == (output in stream_upgrade), f"wrong upgrade framing: {rid}")
        if output in stream_upgrade:
            need(stream_upgrade[output] in statuses, rid)
        by_id[rid] = route
        wire_routes.add((method, path))
        compiled.append((route, compile_route(route, route_doc["pathParameters"])))
    minimum_routes = {
        "pingHead", "pingGet", "version", "info", "containerCreate", "containerStart", "containerStop", "containerRestart",
        "containerInspect", "containerList", "containerDelete", "containerWait", "containerLogs", "containerAttach", "execCreate",
        "execStart", "execInspect", "imageList", "imagePull", "imageInspect", "imageLoad", "networkList", "networkCreate",
        "networkInspect", "networkConnect", "networkDisconnect", "networkDelete", "volumeList", "volumeCreate", "volumeInspect",
        "volumeDelete", "events", "build", "buildSession", "buildkitGrpc"
    }
    need(minimum_routes <= by_id.keys(), f"missing routes: {sorted(minimum_routes - by_id.keys())}")

    life = contract["lifecycle"]["isolated"]
    transitions = life["transitions"]
    states = {*life["states"], "absent"}
    for tr in transitions:
        need(tr["from"] in states and tr["to"] in states, f"unknown state: {tr}")
        need(("operation" in tr) != ("event" in tr), f"transition trigger: {tr}")
        if "operation" in tr:
            route = by_id[tr["operation"]]
            need(tr["status"] in route["status"] or tr["status"] in {rule["status"] for rule in rules.values()}, tr)
    need(not contract["hostPorts"]["forkInheritsHostListeners"] and not contract["hostMounts"]["forkCopiesHostData"], "fork host boundaries")
    tpl = contract["templates"]
    ready = tpl["manualMark"]
    need((ready["plane"], ready["method"], ready["requiresCapability"]) ==
         ("machine-v1", "docker.template.markReady", modes["isolated"]["capability"]), "Machine readiness authority")
    need(tpl["captureBeforeExternalRequests"] and not tpl["publishDuringCapture"], "template capture boundary")
    need("existingMountData" in tpl["coldStartIf"], "data-bearing mounts must start cold")
    need(acceptance["status"] == "requirementsOnly" and acceptance["existingFixture"]["arch"] == "arm64", "acceptance is not a pass report")
    gates, assets = acceptance["gates"], acceptance["assets"]
    need(set(gates) == {"G1", "G5", "G6"} and gates["G6"]["dependsOn"] == ["G5"], "required gates")
    for key, gate in gates.items():
        need(set(gate["requires"]) <= assets.keys() and len({r["id"] for r in gate["checks"]}) == len(gate["checks"]), key)
        need(gate["checks"] and all(r["proof"] for r in gate["checks"]), f"missing proof definitions: {key}")
    need({"amd64EngineFixture", "actualWindowsClients", "desktopCoexistence"} <= set(gates["G5"]["requires"]), "G5 asset floor")
    need({"isolatedRuntime", "testcontainersAndRyuk"} <= set(gates["G6"]["requires"]), "G6 asset floor")
    return compiled


def route_request(contract, compiled, vector):
    mode = vector.get("mode", "isolated")
    method, target = vector["method"], vector["target"]
    path, _, query_string = target.partition("?")
    policy = contract["versionNegotiation"]["isolated"]

    def fail(kind, **params):
        rule = contract["errors"]["rules"][kind]
        message = rule.get("message", kind).format(**params)
        return {"error": kind, "status": rule["status"], "body": None if method == "HEAD" else {"message": message}}

    if not path.startswith("/") or path.startswith("//") or re.search(r"[#\\\s\x00-\x1f]", target):
        return fail("badRequest")
    if mode == "engine":
        return {"forward": target}
    prefix = PREFIX.match(path)
    v = policy["unversioned"]
    if prefix:
        v = prefix[1]
        params = {"version": v, "min": policy["min"], "max": policy["max"]}
        if version(v) < version(policy["min"]):
            return fail("versionTooOld", **params)
        if version(v) > version(policy["max"]):
            return fail("versionTooNew", **params)
        path = path[prefix.end():] or "/"
    elif re.match(r"^/v[0-9]", path):
        return fail("badRequest")
    if re.search(r"%(?![0-9a-fA-F]{2})", path):
        return fail("badRequest")
    matches = [(r, m) for r, p in compiled if r["method"] == method and (m := p.fullmatch(path)) is not None]
    if not matches:
        return fail("unsupported")
    need(len(matches) == 1, f"ambiguous route for {method} {path}")
    route, match = matches[0]
    query = parse_qs(query_string, keep_blank_values=True)
    for name in route.get("unsupportedOptions", ()):
        if any(value and (name != "link" or value.lower() not in ("0", "false")) for value in query.get(name, ())):
            return fail("unsupported")
    for name, since in route.get("querySince", {}).items():
        if any(query.get(name, ())) and version(v) < version(since):
            return fail("unsupported")
    result = {"route": route["id"], "version": v}
    if match.groupdict():
        try:
            params = {k: unquote(s, encoding="utf-8", errors="strict") for k, s in match.groupdict().items()}
        except UnicodeError:
            return fail("badRequest")
        if any(re.search(r"[\x00-\x20\\?#]", s) or (k != "reference" and "/" in s)
               or any(part in ("", ".", "..") for part in s.split("/")) for k, s in params.items()):
            return fail("badRequest")
        result["parameters"] = params
    if route["id"] in ("pingGet", "pingHead"):
        result.update(status=200, apiVersion=policy["pingHeaders"]["API-Version"], body=None if method == "HEAD" else policy["pingGetBody"])
    elif route["id"] == "version":
        # Only the static handshake fields are modeled here; Version and Arch depend on the runtime.
        result["body"] = policy["versionFields"]
    return result


def decode_output(mux, tty, raw):
    if tty:
        return [{"stream": "tty", "hex": raw.hex()}]
    frames, offset = [], 0
    names = {v: k for k, v in mux["outputStreams"].items()}
    while offset < len(raw):
        header = raw[offset:offset + mux["headerBytes"]]
        need(len(header) == 8 and header[mux["streamOffset"]] in names, "invalid stdcopy header")
        need(all(not header[i] for i in mux["reservedZeroOffsets"]), "nonzero stdcopy reserved byte")
        size = int.from_bytes(header[mux["lengthOffset"]:], {"uint32BE": "big"}[mux["lengthType"]])
        offset += len(header)
        need(len(raw) >= offset + size, "truncated stdcopy payload")
        frames.append({"stream": names[header[mux["streamOffset"]]], "hex": raw[offset:offset + size].hex()})
        offset += size
    return frames


def json_lines(contract, vector):
    body = vector["body"]
    need(not body or body.endswith("\n"), "JSON stream missing record delimiter")
    rows = [json.loads(line) for line in body.split("\n")[:-1]]
    need(all(isinstance(row, dict) for row in rows), "stream records must be objects")
    if vector["stream"] == "events":
        spec = contract["streams"]["events"]
        for row in rows:
            need(set(spec["requiredFields"]) <= row.keys(), "missing event fields")
            need(set((spec["actorIdField"], spec["actorAttributesField"])) <= row["Actor"].keys(), "missing actor fields")
    failed = any(isinstance(row.get("error"), str) and row["errorDetail"]["message"] == row["error"] for row in rows)
    return len(rows), failed


def plan_port(contract, vector):
    p = contract["hostPorts"]
    errors = contract["errors"]["rules"]

    def fail(kind):
        return {"status": errors[kind]["status"]}

    guest_port, _, protocol = vector["containerPort"].partition("/")
    if protocol not in p["protocols"]:
        return fail("unsupported")
    if not re.fullmatch(r"[0-9]{1,5}", guest_port) or not 1 <= int(guest_port) <= p["maxFixedPort"]:
        return fail("badRequest")
    raw = vector["binding"]
    try:
        ip = ipaddress.ip_address(raw.get("HostIp") or p["defaultHostIp"])
    except ValueError:
        return fail("badRequest")
    if ip.is_unspecified and not p["wildcardAllowed"]:
        return fail(p["explicitWildcardError"])
    if ip.version != 4:
        return fail("unsupported")
    if ip.is_multicast or ip.packed[0] == 0 or int(ip) == 0xffffffff:
        return fail("grantDenied")
    value = raw.get("HostPort", "")
    if value in p["automaticHostPortValues"]:
        port = None
    elif re.fullmatch(r"[0-9]{1,5}", value) and p["minFixedPort"] <= int(value) <= p["maxFixedPort"]:
        port = int(value)
    else:
        return fail("badRequest")
    if not vector.get("grant", True) or (not ip.is_loopback and not vector.get("nonLoopbackOptIn")):
        return fail("grantDenied")
    if port is not None:
        if port < 1024 and not vector.get("privilegedOptIn"):
            return fail("grantDenied")
        if not vector.get("available", True):
            return fail("conflict")
    return {"hostIp": str(ip), "hostPort": port}


def plan_mount(contract, vector):
    modes = contract["hostMounts"]["allowedModes"]
    errors = contract["errors"]["rules"]

    def fail(kind):
        return {"status": errors[kind]["status"]}

    if "bind" in vector:
        bind = vector["bind"]
        if not re.match(r"^[a-zA-Z]:[\\/]", bind):
            return fail("unsupported")
        fields = bind[2:].split(":")
        if len(fields) not in (2, 3):
            return fail("badRequest")
        source, target, mode = bind[:2] + fields[0], fields[1], fields[2] if len(fields) == 3 else "rw"
    else:
        mount = vector["mount"]
        need(mount["Type"] == "bind", "not a Windows bind example")
        source, target, mode = mount["Source"], mount["Target"], "ro" if mount.get("ReadOnly") else "rw"
    if not re.match(r"^[a-zA-Z]:[\\/][^:]*$", source):
        return fail("unsupported")
    if not target.startswith("/") or mode not in modes:
        return fail("badRequest")
    if not vector.get("grant", True) or not vector.get("reopenIdentityMatches", True):
        return fail("grantDenied")
    return {"source": source, "target": target, "mode": mode}


def select_placement(policy, labels):
    for key in policy["priority"]:
        if key == "standalone":
            return policy[key]
        entry = policy[key]
        if key == "composeProjectLabel":
            if labels.get(entry):
                return policy["composeProject"]
        elif labels.get(entry["key"]) == entry["value"]:
            return "perContainer"
    raise ValueError("no default placement")


def template_digest(policy, value):
    fields = {k: value[k] for k in policy["keyFields"]}
    need(re.fullmatch(r"sha256:[0-9a-f]{64}", fields["imageDigest"]), "template requires a resolved digest")
    mounts = fields["mounts"]
    need(len(mounts) == len({m["target"] for m in mounts}), "template mount targets must be unique")
    fields["mounts"] = sorted(mounts, key=lambda m: m["target"])
    canonical = json.dumps(fields, ensure_ascii=False, separators=(",", ":"), sort_keys=True, allow_nan=False)
    return policy["keyEncoding"]["digestPrefix"] + hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def verify_vectors(contract, compiled, vectors):
    for i, vector in enumerate(vectors["requests"]):
        actual = route_request(contract, compiled, vector)
        need(all(k in actual and actual[k] == v for k, v in vector["expect"].items()), f"request {i}: {actual}")
    for vector in vectors["outputFrames"]:
        try:
            actual = decode_output(contract["streams"]["multiplexed"], vector["tty"], bytes.fromhex(vector["hex"]))
        except ValueError:
            if not vector.get("error"):
                raise
        else:
            need(not vector.get("error") and actual == vector["expect"], f"stdio vector: {vector}")
    for vector in vectors["jsonLines"]:
        need(json_lines(contract, vector) == (vector["rows"], vector["committedError"]), "JSON line vector")
    for key, planner in (("publish", plan_port), ("mounts", plan_mount)):
        for vector in vectors[key]:
            need(planner(contract, vector) == vector["expect"], f"{key} vector: {vector}")
    policy = contract["lifecycle"]["isolated"]
    for vector in vectors["lifecycle"]:
        state = vector["from"]
        conditions = {"force"} if vector.get("force") else set()
        for action, status, end_state in vector["steps"]:
            matches = [tr for tr in policy["transitions"]
                       if tr.get("operation", tr.get("event")) == action and tr["from"] == state
                       and ("when" not in tr or tr["when"] in conditions) and tr.get("unless") not in conditions]
            need(len(matches) == 1 and (matches[0].get("status"), matches[0]["to"]) == (status, end_state), f"{state}: {action}")
            state = end_state
    for vector in vectors["placement"]:
        need(select_placement(policy["placement"], vector["labels"]) == vector["expect"], f"placement vector: {vector}")
    base = vectors["templateBase"]
    policy = contract["templates"]
    for vector in vectors["templateCapture"]:
        guards = set(vector.get("conditions", []))
        source = vector["source"]
        need(guards <= set(policy["captureSkipsIf"]) and source in policy["readySources"], "unknown capture trigger or guard")
        allowed = not guards and (source != "authorizedManualMark" or vector.get("authorized", False))
        need(allowed == vector["expect"], f"template capture vector: {vector}")
    digest = template_digest(policy, base)
    need(digest == vectors["templateBaseDigest"], "base template fingerprint disagrees with golden vector")
    for vector in vectors["templates"]:
        candidate = {**base, **vector["replace"]}
        if vector.get("reverseMounts"):
            candidate["mounts"] = list(reversed(candidate["mounts"]))
        equal = template_digest(policy, candidate) == digest
        conditions = set(vector.get("conditions", []))
        need(conditions <= set(policy["coldStartIf"]), "unknown template guard")
        start = "restore" if equal and not conditions else "cold"
        need((equal, start) == (vector["sameKey"], vector["start"]), f"template vector: {vector}")
    return sum(len(vectors[key]) for key in ("requests", "outputFrames", "jsonLines", "publish", "mounts", "lifecycle", "placement", "templateCapture", "templates"))


def main():
    contract = read("contract.json")
    routes, acceptance, vectors = read(contract["routeFile"]), read(contract["acceptanceFile"]), read("vectors.json")
    compiled = validate(contract, routes, acceptance, vectors)
    count = verify_vectors(contract, compiled, vectors)
    print(f"G1 Docker contract: {len(compiled)} P4 routes, {count} offline vectors; G5/G6 not run")


if __name__ == "__main__":
    main()
