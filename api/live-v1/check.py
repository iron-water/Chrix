#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Offline G1 conformance check; never opens a bank, host share, or listening socket."""

import argparse
from copy import deepcopy
from datetime import date
from ipaddress import IPv4Address
import json
from pathlib import Path
import unicodedata

try:
    from jsonschema import Draft202012Validator
except ImportError:
    raise SystemExit("G1 check requires 'jsonschema' with Draft 2020-12 support (not a runtime dependency)")

HERE = Path(__file__).resolve().parent
SCHEMA = json.loads((HERE / "checkpoint.schema.json").read_bytes())
MAX_BYTES = SCHEMA["x-chrix-maxEncodedBytes"]
VALIDATOR = Draft202012Validator(SCHEMA)
MACHINE_IDS = {"amd64": 62, "arm64": 183}
WRITE = {"write", "readWrite"}


class Rejected(Exception):
    """Only fixed diagnostics; never echo metadata, resolved paths, or secrets."""


def require(condition, code):
    if not condition:
        raise Rejected(code)


def read_bounded(path):
    with path.open("rb") as stream:
        return stream.read(MAX_BYTES + 1)


def decode(raw):
    require(0 < len(raw) <= MAX_BYTES, "encodedSize")

    def unique_members(members):
        result = {}
        for key, value in members:
            require(key not in result, "duplicateKey")
            result[key] = value
        return result

    def no_fraction_or_constant(_):
        raise Rejected("jsonNumber")

    def utf8_strings(value):
        # A JSON escape for a lone surrogate may survive an otherwise strict UTF-8 decode.
        if isinstance(value, str):
            value.encode("utf-8", errors="strict")
        elif isinstance(value, list):
            for item in value:
                utf8_strings(item)
        elif isinstance(value, dict):
            for key, item in value.items():
                utf8_strings(key)
                utf8_strings(item)

    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_members,
                           parse_float=no_fraction_or_constant, parse_constant=no_fraction_or_constant)
        utf8_strings(value)
        return value
    except (ValueError, RecursionError):
        raise Rejected("jsonEncoding") from None


def relative_key(parts):
    for leaf in parts:
        require(len(leaf.encode("utf-16-le")) <= 510 and not leaf.endswith((".", " ")), "relativePath")
        stem = leaf.split(".", 1)[0].rstrip(" ").upper()
        dos_number = (len(stem) == 4 and stem[:3] in {"COM", "LPT"}
                      and (unicodedata.category(stem[3]) == "Nd" or stem[3] in "¹²³"))
        require(stem not in {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"} and not dos_number, "relativePath")
    return tuple(parts)


def port_key(port):
    return port["protocol"], port["hostAddress"], port["hostPort"]


def grant_key(grant):
    return grant["kind"], grant["grantRef"]


def validate_metadata(raw):
    """Checks the serialized contract only. The result grants no authority."""
    doc = decode(raw)
    require(VALIDATOR.is_valid(doc), "schema")
    try:
        date.fromisoformat(doc["createdUtc"][:10])
    except ValueError:
        raise Rejected("createdUtc") from None
    require(doc["banks"]["ram"]["bytes"] < (doc["ramMiB"] << 20), "ramGeometry")

    slots, tags, mounts = set(), set(), set()
    for share in doc["shares"]:
        path = share["guestPath"]
        require(len(path.encode("utf-8")) <= 4095 and "\\" not in path
                and all(ord(ch) >= 32 for ch in path)
                and all(part not in {"", ".", ".."} for part in path[1:].split("/")), "guestPath")
        require(share["slot"] not in slots and share["mountTag"] not in tags and path not in mounts, "duplicateShare")
        slots.add(share["slot"])
        tags.add(share["mountTag"])
        mounts.add(path)

        keys, qids = set(), set()
        for entry in share["qids"]:
            key = relative_key(entry["relativePath"])
            qid = entry["qid"]  # Fixed-width hex preserves unsigned ordering without floating point.
            require(key not in keys and qid not in qids, "duplicateQid")
            require(qid < share["nextQid"], "qidHighWater")
            keys.add(key)
            qids.add(qid)

        fids, bindings = set(), {}
        root = share["rootIdentity"]
        for fid in share["fids"]:
            require(fid["fid"] not in fids, "duplicateFid")
            fids.add(fid["fid"])
            if fid["state"] == "stale":
                continue
            key = relative_key(fid["relativePath"])
            require(key in keys, "fidMissingQid")
            identity, kind = fid["identity"], fid["kind"]
            require(identity["volumeSerial"] == root["volumeSerial"], "fidIdentity")
            require(key or (kind == "directory" and identity == root), "fidIdentity")
            require(bindings.setdefault(key, (identity, kind)) == (identity, kind), "fidIdentity")
            require(share["mode"] == "rw" or fid["access"] not in WRITE, "fidAccess")

    ports = set()
    for port in doc["ports"]:
        try:
            ip = IPv4Address(port["hostAddress"])
        except ValueError:
            raise Rejected("portAddress") from None
        require(str(ip) == port["hostAddress"] and ip.packed[0] != 0 and not ip.is_multicast
                and ip.packed != b"\xff\xff\xff\xff", "portAddress")
        key = port_key(port)
        require(key not in ports, "duplicatePort")
        ports.add(key)

    require(len({g["grantRef"] for g in doc["grants"]}) == len(doc["grants"]), "duplicateGrant")
    return doc


def _fixture_plan(doc, facts):
    # Only for the shipped synthetic vectors. Real facts MUST come from chrixd, its stores,
    # the verified decoder, and pinned handles/reserved sockets, never from this JSON model.
    require(facts["localHost"] and facts["sameUser"] and facts["sealVerified"], "checkpointScope")
    require(all(doc[k] == facts["origin"][k] for k in ("name", "instanceId", "tag", "arch"))
            and doc["arch"] == facts["targetArch"], "checkpointIdentity")
    require(doc["runtime"] == facts["runtime"], "runtimeMismatch")
    require(facts["banksVerified"], "bankMismatch")
    worker = facts["worker"]
    require(worker["machine"] == MACHINE_IDS[doc["arch"]] and worker["cpus"] == doc["cpus"]
            and worker["ramMiB"] == doc["ramMiB"] and worker["ramBytes"] == doc["banks"]["ram"]["bytes"]
            and worker["stateFormatVersion"] == doc["runtime"]["stateFormatVersion"], "workerMismatch")
    require(sorted(worker["shareSlots"]) == sorted(s["slot"] for s in doc["shares"])
            and (not doc["ports"] or worker["networkDevice"]), "deviceMismatch")

    shares = []
    for share in doc["shares"]:
        observed = facts["shares"].get(str(share["slot"]))
        require(observed and observed["mode"] in {"ro", "rw"}
                and all(observed[k] == share[k] for k in ("grantRef", "mountTag", "guestPath")), "sharePolicy")
        require(observed["rootIdentity"] == share["rootIdentity"], "shareRootMismatch")
        mode = "rw" if share["mode"] == observed["mode"] == "rw" else "ro"
        stale = []
        for fid in share["fids"]:
            if fid["state"] == "stale" or (mode == "ro" and fid["access"] in WRITE):
                stale.append(fid["fid"])
                continue
            binding = observed["fids"].get(str(fid["fid"]))
            require(binding == {k: fid[k] for k in ("identity", "kind", "relativePath")}, "shareFidMismatch")
        shares.append([share["slot"], mode, sorted(stale)])

    allowed_grants = set(map(tuple, facts["sourceGrants"])) & set(map(tuple, facts["targetGrants"]))
    grants = [list(grant_key(g)) for g in doc["grants"] if grant_key(g) in allowed_grants]
    if facts["action"] == "fork":
        require(not facts["portRemap"], "forkPortRemap")
        return {"shares": shares, "ports": [], "grants": grants}
    require(facts["action"] == "restore", "unknownAction")

    saved_ports = {port_key(p) for p in doc["ports"]}
    occupied = set(map(tuple, facts["occupiedPorts"]))
    remap = {}
    for protocol, ip, old_port, new_port in facts["portRemap"]:
        require(facts["onPortConflict"] == "allocate", "portRemapOptIn")
        key = protocol, ip, old_port
        require(key in saved_ports and key in occupied and key not in remap
                and type(new_port) is int and 1 <= new_port <= 65535, "badPortRemap")
        remap[key] = new_port
    allowed_ports = set(map(tuple, facts["allowedPorts"]))
    ports, planned = [], set()
    for port in doc["ports"]:
        original = port_key(port)
        new_port = remap.get(original, original[2])
        key = (*original[:2], new_port)
        guest_port = port["guestPort"]
        require(not (original[2] >= 1024 > new_port) and (*original, guest_port) in allowed_ports
                and (*key, guest_port) in allowed_ports, "portPolicy")
        require(key not in planned and key not in occupied, "portConflict")
        planned.add(key)
        ports.append([*key, guest_port])
    return {"shares": shares, "ports": ports, "grants": grants}


def _apply_vector_sets(value, changes):
    for pointer, item in changes.items():
        parts = pointer[1:].split("/")
        parts = [part.replace("~1", "/").replace("~0", "~") for part in parts]
        target = value
        for part in parts[:-1]:
            target = target[int(part) if isinstance(target, list) else part]
        target[int(parts[-1]) if isinstance(target, list) else parts[-1]] = item


def run_vectors():
    vectors = decode(read_bounded(HERE / "vectors.json"))
    count, failures = 0, 0
    for case in vectors["cases"]:
        specimen = deepcopy(vectors["base"])
        _apply_vector_sets(specimen, case.get("set", {}))
        try:
            if "rawHex" in case:
                raw = bytes.fromhex(case["rawHex"])
            elif "raw" in case:
                raw = case["raw"].encode("utf-8")
            else:
                raw = json.dumps(specimen["metadata"]).encode("utf-8")
            doc = validate_metadata(raw)
            result = _fixture_plan(doc, specimen["facts"]) if case.get("plan", False) else "ok"
        except Rejected as error:
            result = str(error)
        count += 1
        if result != case["expect"]:
            failures += 1
            print(f"FAIL {case['name']}: {result if isinstance(result, str) else 'unexpected plan'}")
    print(f"live-v1: {count - failures}/{count} vectors passed (offline contract/model only)")
    return int(failures != 0)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--metadata", type=Path, help="Check one JSON file, without authenticating it")
    args = parser.parse_args()
    Draft202012Validator.check_schema(SCHEMA)
    if args.metadata is None:
        return run_vectors()
    try:
        validate_metadata(read_bounded(args.metadata))
    except OSError:
        print("invalid live metadata: io")
        return 1
    except Rejected as error:
        print(f"invalid live metadata: {error}")
        return 1
    print("live-v1: metadata conforms; authorization and runtime not verified")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
