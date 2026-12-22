# SPDX-License-Identifier: GPL-2.0-or-later
"""Offline P7 contract-vector verifier, not a server, collector, or budget enforcer."""

from copy import deepcopy
import json
from pathlib import Path
import struct

try:
    from jsonschema import Draft7Validator
except ImportError:
    raise SystemExit("events-v1 verification requires the Python jsonschema package") from None

ROOT = Path(__file__).resolve().parent


def unique_pairs(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate key: {key}")
        obj[key] = value
    return obj


def not_json(value):
    raise ValueError(f"not a JSON value: {value}")


def load(name):
    return json.loads((ROOT / name).read_text(encoding="utf-8"),
                      object_pairs_hook=unique_pairs, parse_constant=not_json)


SPEC, WIRE, VECTORS = (load(name) for name in ("schema.json", "kernel-wire.json", "vectors.json"))
D = SPEC["definitions"]
VALIDATORS = {}
PACK = {"bytes8": "8s", "u8": "B", "u16": "H", "u32": "I", "u64": "Q"}


def check(condition, where, *detail):
    if not condition:
        raise AssertionError((where, *detail))


def validate(definition, value):
    if definition not in VALIDATORS:
        VALIDATORS[definition] = Draft7Validator({"$ref": f"#/definitions/{definition}", "definitions": D})
    return VALIDATORS[definition].is_valid(value)


def compact_utf8(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8")


def json_slot(value, pointer):
    keys = [p.replace("~1", "/").replace("~0", "~") for p in pointer.split("/")[1:]]
    for key in keys[:-1]:
        value = value[int(key) if isinstance(value, list) else key]
    return value, int(keys[-1]) if isinstance(value, list) else keys[-1]


def verify_schema():
    Draft7Validator.check_schema(SPEC)
    for method in SPEC["x-chrix-methods"].values():
        for ref in method.values():
            check(ref.split("/")[-1] in D, ref)
    caps = SPEC["x-chrix-event-kind-capabilities"]
    check(set(caps) == {k for k in D["EventKind"]["enum"] if k.startswith(("kernel.", "meter.", "budget."))}, "kind capability coverage")
    known = {}
    for case in VECTORS["schema"]:
        case_id = case["id"]
        if "from" in case:
            definition, value = deepcopy(known[case["from"]])
        else:
            definition, value = case["definition"], deepcopy(case["value"])
        for pointer, replacement in case.get("set", {}).items():
            container, key = json_slot(value, pointer)
            container[key] = replacement
        for pointer in case.get("remove", []):
            container, key = json_slot(value, pointer)
            del container[key]
        known[case_id] = (definition, value)
        expected = case.get("valid", True)
        check(validate(definition, value) == expected, case_id)
        if expected and definition in {"EventItem", "EventNotification", "EventOwnerReport"}:
            item = value["params"]["item"] if definition == "EventNotification" else value
            check(len(compact_utf8(item)) <= SPEC["x-chrix-limits"]["itemUtf8Bytes"], case_id)
    for ceiling in range((1 << 64) - 32, (1 << 64) + 32):
        check(validate("EventU64", str(ceiling)) == (ceiling < 1 << 64), "u64 upper boundary", ceiling)


def unpack(layout, blob, base):
    return {field["name"]: struct.unpack_from("<" + PACK[field["type"]], blob, base + field["offset"])[0]
            for field in WIRE[layout]}


def constants(layout, obj):
    return all(obj[f["name"]] == f["const"] for f in WIRE[layout] if "const" in f)


def need(condition, error):
    if not condition:
        raise ValueError(error)


def project_batch(blob, seen, revision, cpus, prefix_count):
    h_len, r_len = WIRE["headerBytes"], WIRE["recordBytes"]
    need(h_len <= len(blob) <= WIRE["maxBatchBytes"], "length")
    h = unpack("header", blob, 0)
    count, first, through, vcpu = (h[k] for k in ("count", "first", "through", "vcpuId"))
    need((h["magic"], h["major"], h["headerBytes"], h["recordBytes"])
         == (WIRE["magicAscii"].encode("ascii"), WIRE["major"], h_len, r_len)
         and constants("header", h), "header")
    need(count <= WIRE["maxRecords"] and len(blob) == h_len + count * r_len, "length")
    need(vcpu < cpus <= WIRE["maxVcpus"] and h["captureRevision"] == revision > 0, "binding")
    need(1 <= first <= through and count <= through - first + 1, "sequence")
    kinds = {shape["code"]: (kind, shape) for kind, shape in WIRE["kinds"].items()}
    families = {code: family for family, code in WIRE["families"].items()}
    scopes = {code: scope for scope, code in WIRE["peerScopes"].items()}
    prev = first - 1
    items = []
    for i in range(count):
        r = unpack("record", blob, h_len + r_len * i)
        need(prev < r["sourceSeq"] <= through, "sequence")
        prev = r["sourceSeq"]
        need(r["kind"] in kinds and r["pid"] != 0 and constants("record", r), "record")
        kind, rule = kinds[r["kind"]]
        need(all(r[key] == 0 for key in rule["zero"]), "record")
        out = {"kind": kind, "vcpuId": vcpu, "pid": r["pid"], "captureRevision": str(revision)}
        if kind == "kernel.fileWrite":
            need(r["prefixIndex"] < prefix_count <= WIRE["maxWritePrefixes"]
                 and 1 <= r["bytesWritten"] <= 2147483647, "record")
            out.update(prefixIndex=r["prefixIndex"], bytesWritten=r["bytesWritten"])
        if kind == "kernel.connect":
            need(r["family"] in families and r["peerScope"] in scopes, "record")
            out.update(family=families[r["family"]], peerScope=scopes[r["peerScope"]])
        items.append(out)
    if through <= seen:
        return {"seen": seen, "lost": 0, "items": []}
    need(first > seen, "sequence")
    return {"seen": through, "lost": through - seen - count, "items": items}


def verify_kernel():
    for layout, length in (("header", "headerBytes"), ("record", "recordBytes")):
        offset = 0
        for field in WIRE[layout]:
            check(offset == field["offset"], layout, field["name"], offset)
            offset += struct.calcsize("<" + PACK[field["type"]])
        check(offset == WIRE[length], layout)
    check(WIRE["headerBytes"] + WIRE["maxRecords"] * WIRE["recordBytes"] == WIRE["maxBatchBytes"], "batch bound")
    check(D["EventVcpuId"]["maximum"] + 1 == WIRE["maxVcpus"], "vcpu bound")
    check(D["EventPrefixIndex"]["maximum"] + 1 == D["EventWritePrefixes"]["maxItems"] == WIRE["maxWritePrefixes"], "prefix bound")
    prior = {}
    for case in VECTORS["kernelBatches"]:
        base = prior.get(case.get("from"), {})
        v = base | case
        prior[v["id"]] = v
        blob = bytearray.fromhex(v["hex"])
        for offset, raw in v.get("patch", []):
            patch = bytes.fromhex(raw)
            check(offset + len(patch) <= len(blob), v["id"], "bad fixture patch")
            blob[offset:offset + len(patch)] = patch
        if v.get("trim"):
            del blob[-v["trim"]:]
        try:
            actual = project_batch(blob, v["seen"], v.get("revision", 1), v.get("cpus", 1), v.get("prefixCount", 0))
        except ValueError as exc:
            check(v.get("error") == str(exc), v["id"], str(exc))
        else:
            check("error" not in v and actual == v["expected"], v["id"], actual)


def match_prefix(prefixes, path, enabled):
    encoded = []
    need(len(prefixes) <= WIRE["maxWritePrefixes"] and len(set(prefixes)) == len(prefixes), "prefix")
    for raw in prefixes:
        try:
            p = raw.encode("utf-8", errors="strict")
        except UnicodeEncodeError:
            raise ValueError("prefix") from None
        need(p.startswith(b"/") and len(p) <= WIRE["maxWritePrefixUtf8Bytes"]
             and b"\\" not in p and not any(c < 32 or c == 127 for c in p)
             and (p == b"/" or all(s not in (b"", b".", b"..") for s in p.split(b"/")[1:])), "prefix")
        encoded.append(p)
    if not enabled or not encoded:
        return None
    if path is None:
        return "sourceLoss"
    try:
        p = path.encode("utf-8", errors="strict")
    except UnicodeEncodeError:
        return "sourceLoss"
    if not p.startswith(b"/") or len(p) > WIRE["maxResolvedPathBytes"]:
        return "sourceLoss"
    matches = [i for i, prefix in enumerate(encoded)
               if prefix == b"/" or p == prefix or p.startswith(prefix + b"/")]
    return max(matches, key=lambda i: len(encoded[i]), default=None)


def verify_prefixes():
    for v in VECTORS["prefixes"]:
        prefixes = v["prefixes"].copy()
        if "repeatPrefix" in v:
            unit, count = v["repeatPrefix"]
            prefixes.append("/" + unit * count)
        try:
            actual = match_prefix(prefixes, v.get("path"), v.get("enabled", True))
        except ValueError as exc:
            check(v.get("error") == str(exc), v["id"], str(exc))
        else:
            check("error" not in v and actual == v["match"], v["id"], actual)


def page(journal, request):
    floor, head = journal["floor"], journal["head"]
    limit = request.get("limit", D["EventQueryParams"]["properties"]["limit"]["default"])
    kinds = request.get("kinds", D["EventKind"]["enum"])
    name = request.get("name")
    pos, items = floor, []
    if "after" in request:
        epoch, pos = request["after"]
        if epoch != "current":
            pos, items = floor, [[floor, "epochChanged"]]
        elif pos > head:
            return {"error": -32602}
        elif pos < floor:
            pos, items = floor, [[floor, "retention"]]
    initial = pos
    for seq, machine, kind, *why in journal["rows"]:
        if seq <= initial:
            continue
        if len(items) == limit:
            break
        pos = seq
        if name is not None and machine != name:
            continue
        if why:
            prefixes = ("kernel.",) if why[0] == "sourceLoss" else ("meter.", "budget.")
            if any(k.startswith(prefixes) for k in kinds):
                items.append([seq, why[0]])
        elif kind in kinds:
            items.append([seq, kind])
    return {"items": items, "next": pos, "hasMore": pos < head}


def verify_journal():
    journal = VECTORS["journal"]
    check([r[0] for r in journal["rows"]] == list(range(journal["floor"] + 1, journal["head"] + 1)), "noncontiguous fixture")
    for case in journal["cases"]:
        expected = {k: case[k] for k in ("error", "items", "next", "hasMore") if k in case}
        actual = page(journal, case)
        check(expected == actual, case["id"], actual)
    for case in VECTORS["retention"]:
        floor = case["floor"]
        for seq, appended, retention in case["entries"]:
            if case["nowMs"] - appended >= retention * 1000:
                floor = max(floor, seq)
        suffix = [seq for seq, *_ in case["entries"] if seq > floor]
        if len(suffix) > case["cap"]:
            floor = suffix[-case["cap"] - 1]
        check(floor == case["expectedFloor"], case["id"], floor)


def verify_budget():
    metrics = D["EventBudgetMetric"]["enum"]
    check(set(metrics) == set(D["EventCounters"]["properties"]), "meter and budget metric sets differ")
    for case in VECTORS["budget"]:
        limits, observed = case["limits"], case["observed"]
        check(all(k in metrics and validate("EventPositiveU64", val) for k, val in limits.items()), case["id"])
        check(all(k in metrics and validate("EventU64", val) for k, val in observed.items()), case["id"])
        over = [k for k in metrics if k in limits and k in observed and int(observed[k]) > int(limits[k])]
        missing = [k for k in metrics if k in limits and k not in observed]
        actual = ["budget.exceeded", over[0]] if over else ["budget.unavailable", missing[0]] if missing else None
        check(actual == case["event"], case["id"], actual)


if __name__ == "__main__":
    verify_schema()
    verify_kernel()
    verify_prefixes()
    verify_journal()
    verify_budget()
    count = sum(len(cases) for k, cases in VECTORS.items() if k != "journal") + len(VECTORS["journal"]["cases"])
    print(f"events-v1: {count} contract vectors passed (offline; no implementation exercised)")
