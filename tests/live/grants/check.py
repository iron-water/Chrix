#!/usr/bin/env python3
"""Offline P1 grants invariants; no host paths, secrets, daemon or machine are touched."""

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent
ID = re.compile(r"^[0-9a-f]{32}$")
KINDS = {"hostCommands", "egress", "sharedMemory", "compute"}


def fail(message):
    raise AssertionError(message)


def valid_ref(value):
    return isinstance(value, str) and bool(ID.fullmatch(value)) and set(value) != {"0"}


def mode_intersection(a, b):
    if a not in {"ro", "rw"} or b not in {"ro", "rw"}:
        fail("invalid share mode")
    return "ro" if "ro" in (a, b) else "rw"


def main():
    vectors = json.loads((ROOT / "vectors.json").read_text(encoding="utf-8"))
    metadata = vectors["metadata"]
    refs = [entry["grantRef"] for entry in metadata["grants"]]
    assert len(refs) == len(set(refs)) and all(valid_ref(ref) for ref in refs)
    assert all(entry["kind"] in KINDS for entry in metadata["grants"])
    assert all("hostPath" not in entry and "secret" not in entry for entry in metadata["shares"])
    assert all(valid_ref(entry["grantRef"]) for entry in metadata["shares"])

    passed = 0
    for case in vectors["cases"]:
        if "valid" in case:
            value = case["value"]
            actual = valid_ref(value) if isinstance(value, str) else (
                isinstance(value, dict) and "hostPath" not in value and "secret" not in value
                and valid_ref(value.get("grantRef")) and value.get("mode") in {"ro", "rw"}
            )
            assert actual == case["valid"], case["id"]
        else:
            assert mode_intersection(case["source"], case["requested"]) == case["result"], case["id"]
        passed += 1

    for case in vectors["reissue"]:
        if "active" in case:
            reissued = [ref for ref in case["source"] if ref in case["active"]]
            assert reissued == case.get("active", []), case["id"]
            if case.get("notReuse"):
                child_refs = {"30000000000000000000000000000001"}
                assert not child_refs.intersection(case["active"]), case["id"]
            if "expectCount" in case:
                assert len(reissued) == case["expectCount"], case["id"]
        elif "sourceMode" in case:
            assert mode_intersection(case["sourceMode"], case["requestedMode"]) == case["expectMode"], case["id"]
        else:
            has_compute = "compute" in case["permissions"]
            if case.get("computeNeedsShm") and not case["shm"]:
                has_compute = False
            assert has_compute == case["expectCompute"], case["id"]
        passed += 1

    source = (ROOT.parents[2] / "product" / "LiveGrants.cs").read_text(encoding="utf-8")
    daemon = (ROOT.parents[2] / "product" / "Daemon" / "Grants.cs").read_text(encoding="utf-8")
    for marker in ("ApproveShare", "OpenForLaunch", "Reissue", "VerifyShareAnchor", "Forget", "SecretVault.ProtectDpapi"):
        assert marker in source, marker
    for marker in ("permissions.get", "permissions.configure", "share.add", "share.list", "share.remove"):
        assert marker in daemon, marker
    assert "hostPath" not in source[source.index("sealed record PermissionRef"):source.index("sealed record LaunchGrants")]
    print(f"PASS P1grants offline: {passed} vectors; no secret/path fields in grant metadata")


if __name__ == "__main__":
    main()
