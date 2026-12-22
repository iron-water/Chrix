# SPDX-License-Identifier: GPL-2.0-or-later
"""Loader for api/machine-v1/openrpc.json shared by the fake server and the
contract tests.  Zero dependencies.

The contract file is the single source of truth: method names, parameter
schemas, result schemas, error codes and the capability vocabulary are read
from it at runtime.  Only wire constants that the OpenRPC document cannot
express (uint32 LE framing, 262144 max frame, pipe naming) come from the
board's interoperability ruling and are recorded here as WIRE_*.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from schema import Validator, type_name  # noqa: F401  (type_name re-exported)

# Board ruling (.work/product-v1/board.md), not expressible in OpenRPC.
WIRE_MAX_FRAME = 262144
WIRE_HEADER = "uint32le"
WIRE_ENCODING = "utf-8"
WIRE_PIPE_PREFIX = "chrix-"
WIRE_STREAM_PIPE_PREFIX = "chrix-stream-"

# JSON-RPC 2.0 standard codes + the board's Machine API codes.
JSONRPC_PARSE_ERROR = -32700
JSONRPC_INVALID_REQUEST = -32600
JSONRPC_METHOD_NOT_FOUND = -32601
JSONRPC_INVALID_PARAMS = -32602
JSONRPC_INTERNAL_ERROR = -32603
MACHINE_NOT_INITIALIZED = -32001
MACHINE_UNSUPPORTED_VERSION = -32002
MACHINE_UNSUPPORTED = -32003
MACHINE_NOT_FOUND = -32004
MACHINE_CONFLICT = -32005

STANDARD_ERRORS = {
    JSONRPC_PARSE_ERROR: "Parse error",
    JSONRPC_INVALID_REQUEST: "Invalid Request",
    JSONRPC_METHOD_NOT_FOUND: "Method not found",
    JSONRPC_INVALID_PARAMS: "Invalid params",
    JSONRPC_INTERNAL_ERROR: "Internal error",
    MACHINE_NOT_INITIALIZED: "Not initialized",
    MACHINE_UNSUPPORTED_VERSION: "Unsupported protocol major version",
    MACHINE_UNSUPPORTED: "Unsupported capability",
    MACHINE_NOT_FOUND: "Not found",
    MACHINE_CONFLICT: "Conflict",
}

# Capability vocabulary from the board ruling; openrpc.json may extend it via
# x-capabilities / initialize result schema enum.
BOARD_CAPABILITIES = [
    "liveFork",
    "hostShares",
    "portForward",
    "dockerEngine",
    "dockerIsolated",
    "wayland",
    "kernelEvents",
    "arch.arm64",
]


class SpecError(Exception):
    pass


@dataclass
class Param:
    name: str
    schema: Any
    required: bool
    raw: dict


@dataclass
class Method:
    name: str
    params: list[Param]
    result_schema: Any
    result_name: str
    errors: list[dict]
    raw: dict
    tags: list[str] = field(default_factory=list)

    def param(self, name: str) -> Param | None:
        for p in self.params:
            if p.name == name:
                return p
        return None

    @property
    def required_params(self) -> list[str]:
        return [p.name for p in self.params if p.required]


class Spec:
    def __init__(self, path: Path):
        self.path = Path(path)
        raw_bytes = self.path.read_bytes()
        self.sha256 = hashlib.sha256(raw_bytes).hexdigest()
        try:
            self.raw = json.loads(raw_bytes.decode("utf-8"))
        except Exception as exc:  # noqa: BLE001
            raise SpecError(f"{self.path}: not valid UTF-8 JSON: {exc}") from exc
        if not isinstance(self.raw, dict):
            raise SpecError(f"{self.path}: top-level must be an object")
        self.validator = Validator(self.raw)
        self._load()

    # -- loading --
    def _deref(self, node: Any) -> Any:
        return self.validator.resolve(node)

    def _load(self) -> None:
        raw = self.raw
        if "methods" not in raw or not isinstance(raw["methods"], list):
            raise SpecError("openrpc: missing methods[]")
        self.methods: dict[str, Method] = {}
        self.errors: dict[int, str] = dict(STANDARD_ERRORS)
        for entry in raw.get("components", {}).get("errors", {}).values():
            err = self._deref(entry)
            if isinstance(err, dict) and isinstance(err.get("code"), int):
                self.errors[err["code"]] = str(err.get("message", ""))
        for raw_method in raw["methods"]:
            m = self._deref(raw_method)
            if not isinstance(m, dict) or not isinstance(m.get("name"), str):
                raise SpecError(f"openrpc: bad method entry {raw_method!r}")
            params: list[Param] = []
            for raw_param in m.get("params") or []:
                p = self._deref(raw_param)
                if not isinstance(p, dict) or not isinstance(p.get("name"), str):
                    raise SpecError(f"openrpc: bad param in {m['name']}: {raw_param!r}")
                params.append(
                    Param(
                        name=p["name"],
                        schema=p.get("schema", {}),
                        required=bool(p.get("required", False)),
                        raw=p,
                    )
                )
            result = self._deref(m.get("result"))
            if isinstance(result, dict):
                result_schema = result.get("schema", {})
                result_name = str(result.get("name", "result"))
            else:
                result_schema = {}
                result_name = "result"
            errors = []
            for raw_err in m.get("errors") or []:
                err = self._deref(raw_err)
                if isinstance(err, dict) and isinstance(err.get("code"), int):
                    errors.append(err)
                    self.errors.setdefault(err["code"], str(err.get("message", "")))
            tags = [str(t.get("name") if isinstance(t, dict) else t) for t in (m.get("tags") or [])]
            self.methods[m["name"]] = Method(
                name=m["name"],
                params=params,
                result_schema=result_schema,
                result_name=result_name,
                errors=errors,
                raw=m,
                tags=tags,
            )
        if "initialize" not in self.methods:
            raise SpecError("openrpc: initialize method is required")
        self.transport = raw.get("x-chrix-transport") or {}
        self.protocol_major = raw.get("x-chrix-protocol-major", 1)
        self.envelopes = {}
        raw_envelopes = self.transport.get("envelopes") if isinstance(self.transport, dict) else None
        if isinstance(raw_envelopes, dict):
            for key, value in raw_envelopes.items():
                self.envelopes[str(key)] = self._deref(value)
        kind_caps = raw.get("x-chrix-event-kind-capabilities")
        self.event_kind_capabilities: dict[str, str] = {}
        if isinstance(kind_caps, dict):
            self.event_kind_capabilities = {str(k): str(v) for k, v in kind_caps.items()}
        self.notifications = self._load_notifications(raw.get("x-chrix-notifications") or [])
        caps = raw.get("x-chrix-capabilities")
        self.capability_defs: dict[str, dict] = {}
        if isinstance(caps, dict):
            for key, value in caps.items():
                self.capability_defs[key] = value if isinstance(value, dict) else {}
        self.capabilities = self._load_capabilities()
        self.all_capabilities = self._load_all_capabilities()

    def _load_notifications(self, entries) -> list[dict]:
        out = []
        for entry in entries:
            if not isinstance(entry, dict) or not isinstance(entry.get("name"), str):
                continue
            params_schema = entry.get("params")
            if params_schema is not None:
                params_schema = self._deref(params_schema)
            envelope = entry.get("envelope")
            if envelope is not None:
                envelope = self._deref(envelope)
            out.append(
                {
                    "name": entry["name"],
                    "direction": entry.get("direction"),
                    "description": entry.get("description", ""),
                    "params_schema": params_schema,
                    "envelope_schema": envelope,
                    "workItem": entry.get("workItem"),
                    "raw": entry,
                }
            )
        return out

    def notification(self, name: str) -> dict | None:
        for entry in self.notifications:
            if entry["name"] == name:
                return entry
        return None

    def _load_all_capabilities(self) -> list[str]:
        """Capability vocabulary needed to satisfy every gate in the contract.

        x-chrix-capabilities is the documented vocabulary; methods may also
        require names that are only referenced from x-chrix-requires or
        x-chrix-capability-conditions, so the "everything" set is their union.
        """
        names = set(self.capabilities)
        for method in self.methods.values():
            names.update(self.method_capabilities(method))
            for condition in self.capability_conditions(method):
                names.update(str(c) for c in condition.get("requires", []))
        return sorted(names)

    def _load_capabilities(self) -> list[str]:
        raw = self.raw
        if self.capability_defs:
            return list(self.capability_defs)
        for candidate in (
            raw.get("x-capabilities"),
            raw.get("info", {}).get("x-capabilities") if isinstance(raw.get("info"), dict) else None,
        ):
            if isinstance(candidate, list) and all(isinstance(c, str) for c in candidate):
                return list(candidate)
        # initialize result schema: {major, capabilities: {type: array, items: {enum: [...]}}}
        init = self.methods["initialize"]
        node = init.result_schema
        if isinstance(node, dict):
            caps = (node.get("properties") or {}).get("capabilities")
            caps = self._deref(caps) if caps is not None else None
            if isinstance(caps, dict):
                items = self._deref(caps.get("items"))
                if isinstance(items, dict):
                    enum = items.get("enum")
                    if isinstance(enum, list) and all(isinstance(c, str) for c in enum):
                        return list(enum)
                    one_of = items.get("oneOf") or []
                    names = []
                    for branch in one_of:
                        branch = self._deref(branch)
                        if isinstance(branch, dict) and isinstance(branch.get("const"), str):
                            names.append(branch["const"])
                    if names:
                        return names
        return list(BOARD_CAPABILITIES)

    def capability_requires(self, name: str) -> list[str]:
        definition = self.capability_defs.get(name) or {}
        requires = definition.get("requires") or []
        return [str(r) for r in requires] if isinstance(requires, list) else []

    def capability_closure_errors(self, declared: list[str]) -> list[str]:
        """Declared capabilities must include everything their definitions require."""
        errors = []
        have = set(declared)
        for name in declared:
            for req in self.capability_requires(name):
                if req not in have:
                    errors.append(f"capability {name!r} requires {req!r} which is not declared")
        return errors

    def transport_value(self, *path, default=None):
        node: Any = self.transport
        for key in path:
            if not isinstance(node, dict) or key not in node:
                return default
            node = node[key]
        return node

    # -- lookups --
    def method(self, name: str) -> Method:
        try:
            return self.methods[name]
        except KeyError:
            raise SpecError(f"openrpc has no method {name!r}") from None

    def has_method(self, name: str) -> bool:
        return name in self.methods

    def methods_with_prefix(self, prefix: str) -> list[Method]:
        return [m for m in self.methods.values() if m.name.startswith(prefix)]

    # -- validation --
    def params_schema(self, method: Method) -> Any | None:
        """Whole-object params schema (x-chrix-params-schema) when declared."""
        node = method.raw.get("x-chrix-params-schema")
        if node is None:
            return None
        return self._deref(node)

    def validate_params(self, method: Method, params: Any) -> list[str]:
        if not isinstance(params, dict):
            return [f"params must be an object (by-name), got {type_name(params)}"]
        whole = self.params_schema(method)
        if whole is not None:
            return self.validator.validate(params, whole, "params")
        errors: list[str] = []
        for p in method.params:
            if p.name not in params:
                if p.required:
                    errors.append(f"params.{p.name}: missing required param")
                continue
            errors.extend(self.validator.validate(params[p.name], p.schema, f"params.{p.name}"))
        known = {p.name for p in method.params}
        for key in params:
            if key not in known:
                errors.append(f"params.{key}: unexpected param")
        return errors

    def validate_result(self, method: Method, result: Any) -> list[str]:
        return self.validator.validate(result, method.result_schema, "result")

    def validate_instance(self, instance: Any, schema: Any, path: str = "$") -> list[str]:
        return self.validator.validate(instance, schema, path)

    def schema(self, ref: str) -> Any:
        """Resolve '#/components/schemas/Name' or a bare schema name."""
        if ref.startswith("#"):
            return self.validator.pointer(ref)
        schemas = self.raw.get("components", {}).get("schemas", {})
        if ref in schemas:
            return self.validator.resolve(schemas[ref])
        raise SpecError(f"unknown schema {ref!r}")

    def find_schema(self, *names: str) -> Any | None:
        schemas = self.raw.get("components", {}).get("schemas", {})
        lowered = {k.lower(): k for k in schemas}
        for name in names:
            if name in schemas:
                return self.validator.resolve(schemas[name])
            if name.lower() in lowered:
                return self.validator.resolve(schemas[lowered[name.lower()]])
        return None

    # -- capability mapping --
    def method_capabilities(self, method: Method) -> list[str]:
        """Capabilities a method requires outright (x-chrix-requires)."""
        for key in ("x-chrix-requires", "x-capabilities", "x-requires"):
            value = method.raw.get(key)
            if isinstance(value, list) and all(isinstance(v, str) for v in value):
                return list(value)
        return []

    def capability_conditions(self, method: Method) -> list[dict]:
        """Param-conditional capabilities (x-chrix-capability-conditions)."""
        value = method.raw.get("x-chrix-capability-conditions")
        if not isinstance(value, list):
            return []
        out = []
        for item in value:
            if (
                isinstance(item, dict)
                and isinstance(item.get("param"), str)
                and "equals" in item
                and isinstance(item.get("requires"), list)
            ):
                out.append(item)
        return out

    def spec_capabilities_for(self, method_name: str) -> list[str]:
        if method_name in self.methods:
            return self.method_capabilities(self.methods[method_name])
        return []

    def stream_params(self, method: Method) -> dict[str, str]:
        """Stream-typed params of a method and their direction (x-chrix-stream-params)."""
        value = method.raw.get("x-chrix-stream-params")
        if isinstance(value, dict):
            return {str(k): str(v) for k, v in value.items()}
        return {}


def load_spec(path: str | Path) -> Spec:
    return Spec(Path(path))
