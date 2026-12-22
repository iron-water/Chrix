#!/usr/bin/env python3
"""Generate typed Chrix Machine API v1 surfaces from api/machine-v1/openrpc.json.

Generated outputs (never edited by hand; SDK authors consume them as-is):

  sdk/dotnet/MachineTypes.g.cs   namespace Chrix.Sdk.Generated
  sdk/python/machine_types.py    standard-library-only typing module
  sdk/js/machine-types.d.ts      TypeScript declarations

Usage:

  python -B tools/machine-codegen.py          # rewrite the three generated files
  python -B tools/machine-codegen.py --check  # re-verify the checked-in files

Design notes:

  * api/machine-v1/openrpc.json is the single source of truth. Method names,
    parameter/result objects, stream mappings, capability requirements,
    notifications, error codes and transport constants are all read from it.
  * Parameter objects come from each method's ``x-chrix-params-schema`` (the
    complete Draft-07 object definition, including object-level constraints);
    results come from ``result.schema`` without inventing a wrapper.
  * ``$ref`` pointers are resolved relative to the whole document; ``allOf``
    compositions are merged into one shape (constraint-only branches such as
    ``if``/``then``/``else`` are validation rules, not fields).
  * Fields outside ``required`` are optional, not nullable: C# nullable members
    omit on null (``JsonIgnoreCondition.WhenWritingNull``), Python uses
    ``NotRequired[...]``, TypeScript uses ``?``.
  * Wire values that are decimal strings (``EventU64`` and positive variants)
    stay strings in every generated type; callers convert internally.
  * TypeScript property names that collide with reserved words are quoted
    (for example ``"default"``), C# members are PascalCase with pinned
    ``[JsonPropertyName]`` and collision escape, Python identifiers are
    validated (functional TypedDict fallback for non-identifiers).
  * The generator fails loudly on schema constructs it does not understand
    instead of silently emitting a wrong type.

``--check`` re-generates everything in memory, validates the contract
invariants, asserts every method/schema/capability/error/notification is
present in every generated file, and compares bytes with the checked-in files.
Exit code 0 means the three generated files are in sync with openrpc.json.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import keyword
import re
import sys
import textwrap
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Sequence

ROOT = Path(__file__).resolve().parent.parent
OPENRPC_PATH = ROOT / "api" / "machine-v1" / "openrpc.json"
DOTNET_PATH = ROOT / "sdk" / "dotnet" / "MachineTypes.g.cs"
PYTHON_PATH = ROOT / "sdk" / "python" / "machine_types.py"
TYPESCRIPT_PATH = ROOT / "sdk" / "js" / "machine-types.d.ts"

CSHARP_KEYWORDS = frozenset(
    """abstract as base bool break byte case catch char checked class const continue decimal
    default delegate do double else enum event explicit extern false finally fixed float for
    foreach goto if implicit in int interface internal is lock long namespace new null object
    operator out override params private protected public readonly ref return sbyte sealed short
    sizeof stackalloc static string struct switch this throw true try typeof uint ulong unchecked
    unsafe ushort using virtual void volatile while""".split()
)

# JavaScript/TypeScript reserved words plus contextual keywords that are risky
# as unquoted property names. Anything in this set is emitted as a quoted key.
TS_RESERVED = frozenset(
    """break case catch class const continue debugger default delete do else enum export extends
    false finally for function if import in instanceof new null return super switch this throw
    true try typeof var void while with as implements interface let package private protected
    public static yield await async type namespace module declare abstract readonly keyof infer
    is asserts satisfies using of get set from global require""".split()
)

CS_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
TS_IDENT_RE = re.compile(r"^[A-Za-z_$][A-Za-z0-9_$]*$")
PY_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")

INT_MIN = -2147483648
INT_MAX = 2147483647


# ---------------------------------------------------------------------------
# Spec loading and validation
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Spec:
    path: Path
    sha256: str
    document: dict[str, Any]
    openrpc_version: str
    contract_version: str
    protocol_major: int
    schemas: dict[str, dict[str, Any]]
    errors: dict[str, dict[str, Any]]
    methods: list[dict[str, Any]]
    notifications: list[dict[str, Any]]
    capabilities: dict[str, dict[str, Any]]
    work_items: dict[str, dict[str, Any]]
    event_kind_capabilities: dict[str, str]
    transport: dict[str, Any]


def _ref_name(ref: str, section: str) -> str:
    prefix = f"#/components/{section}/"
    if not isinstance(ref, str) or not ref.startswith(prefix):
        raise ValueError(f"unsupported $ref {ref!r} (expected {prefix}...)")
    return ref[len(prefix):]


def load_spec(path: Path) -> Spec:
    raw = path.read_bytes()
    document = json.loads(raw.decode("utf-8"))
    schemas = document["components"]["schemas"]
    errors = document["components"]["errors"]

    def check_refs(value: Any, where: str) -> None:
        if isinstance(value, dict):
            for key, child in value.items():
                if key == "$ref":
                    target = child
                    if target.startswith("#/components/schemas/"):
                        if _ref_name(target, "schemas") not in schemas:
                            raise ValueError(f"unresolved schema $ref at {where}: {target}")
                    elif target.startswith("#/components/errors/"):
                        if _ref_name(target, "errors") not in errors:
                            raise ValueError(f"unresolved error $ref at {where}: {target}")
                    else:
                        raise ValueError(f"unsupported $ref at {where}: {target}")
                else:
                    check_refs(child, f"{where}.{key}")
        elif isinstance(value, list):
            for index, child in enumerate(value):
                check_refs(child, f"{where}[{index}]")

    check_refs(document, "$")

    methods = document["methods"]
    capabilities = document["x-chrix-capabilities"]
    notifications = document.get("x-chrix-notifications", [])
    transport = document["x-chrix-transport"]

    seen_methods: set[str] = set()
    for method in methods:
        name = method["name"]
        if name in seen_methods:
            raise ValueError(f"duplicate method {name}")
        seen_methods.add(name)
        params_ref = method.get("x-chrix-params-schema", {}).get("$ref")
        if not params_ref:
            raise ValueError(f"{name}: missing x-chrix-params-schema")
        params_name = _ref_name(params_ref, "schemas")
        params_schema = schemas[params_name]
        if params_schema.get("type") != "object" or "properties" not in params_schema:
            raise ValueError(f"{name}: params schema {params_name} is not an object definition")
        descriptors = method["params"]
        if {p["name"] for p in descriptors} != set(params_schema["properties"]):
            raise ValueError(f"{name}: parameter descriptors disagree with {params_name}")
        if {p["name"] for p in descriptors if p.get("required")} != set(params_schema.get("required", ())):
            raise ValueError(f"{name}: required descriptors disagree with {params_name}")
        result_schema = method["result"]["schema"]
        if "$ref" not in result_schema:
            raise ValueError(f"{name}: result schema must be a $ref")
        _ref_name(result_schema["$ref"], "schemas")
        for error in method["errors"]:
            _ref_name(error["$ref"], "errors")
        for required_cap in method["x-chrix-requires"]:
            if required_cap not in capabilities:
                raise ValueError(f"{name}: unknown required capability {required_cap}")
        for condition in method.get("x-chrix-capability-conditions", ()):
            for required_cap in condition["requires"]:
                if required_cap not in capabilities:
                    raise ValueError(f"{name}: unknown conditional capability {required_cap}")
        for field_name, direction in method.get("x-chrix-stream-params", {}).items():
            if field_name not in params_schema["properties"]:
                raise ValueError(f"{name}: stream param {field_name} is not declared")
            if direction not in ("upload", "download"):
                raise ValueError(f"{name}: bad stream direction {direction}")

    for notification in notifications:
        if notification["name"] in seen_methods:
            raise ValueError(f"notification {notification['name']} collides with a method")
        _ref_name(notification["params"]["$ref"], "schemas")
        _ref_name(notification["envelope"]["$ref"], "schemas")

    for kind, capability in document["x-chrix-event-kind-capabilities"].items():
        if capability not in capabilities:
            raise ValueError(f"event kind {kind} maps to unknown capability {capability}")

    return Spec(
        path=path,
        sha256=hashlib.sha256(raw).hexdigest(),
        document=document,
        openrpc_version=document["openrpc"],
        contract_version=document["info"]["version"],
        protocol_major=document["x-chrix-protocol-major"],
        schemas=schemas,
        errors=errors,
        methods=methods,
        notifications=notifications,
        capabilities=capabilities,
        work_items=document["x-chrix-work-items"],
        event_kind_capabilities=document["x-chrix-event-kind-capabilities"],
        transport=transport,
    )


# ---------------------------------------------------------------------------
# Schema IR
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class TRef:
    name: str


@dataclass(frozen=True)
class TPrim:
    kind: str  # string | integer | boolean | null
    minimum: int | None = None
    maximum: int | None = None


@dataclass(frozen=True)
class TLiteral:
    value: Any  # str | int | bool


@dataclass(frozen=True)
class TEnum:
    values: tuple[str, ...]


@dataclass(frozen=True)
class TArray:
    item: "TypeExpr"


@dataclass(frozen=True)
class TMap:
    value: "TypeExpr"


@dataclass(frozen=True)
class TFreeObject:
    pass


@dataclass(frozen=True)
class TAny:
    pass


@dataclass(frozen=True)
class TUnion:
    members: tuple["TypeExpr", ...]


@dataclass(frozen=True)
class TInlineObject:
    fields: tuple["Field", ...]


TypeExpr = Any  # Union[TRef, TPrim, TLiteral, TEnum, TArray, TMap, TFreeObject, TAny, TUnion, TInlineObject]


@dataclass(frozen=True)
class Field:
    json_name: str
    expr: TypeExpr
    required: bool
    description: str


@dataclass(frozen=True)
class AuxDef:
    name: str
    kind: str  # object | enum
    description: str
    fields: tuple[Field, ...] = ()
    values: tuple[str, ...] = ()


@dataclass(frozen=True)
class SchemaDef:
    name: str
    kind: str  # object | enum | primitive | array | ref | union | map | constraint
    description: str
    expr: TypeExpr | None = None
    fields: tuple[Field, ...] = ()
    values: tuple[str, ...] = ()


@dataclass(frozen=True)
class MethodInfo:
    name: str
    params_schema: str
    result_schema: str
    work_item: str
    requires: tuple[str, ...]
    instance_bound: bool
    stream_params: tuple[tuple[str, str], ...]
    error_names: tuple[str, ...]
    error_codes: tuple[int, ...]
    conditions: tuple[dict[str, Any], ...]
    summary: str


@dataclass
class Model:
    spec: Spec
    schemas: dict[str, SchemaDef]
    order: tuple[str, ...]  # dependency order (Python definitions)
    aux_defs: tuple[AuxDef, ...]  # every auxiliary type, in emission order
    aux_owner: dict[str, tuple[str, str]]  # aux name -> (owner schema, field json name)
    methods: tuple[MethodInfo, ...]


def is_string_union(expr: TUnion, schemas: dict[str, SchemaDef]) -> tuple[str, ...] | None:
    values: list[str] = []
    for member in expr.members:
        if isinstance(member, TRef):
            target = schemas[member.name]
            if target.kind == "enum":
                values.extend(target.values)
                continue
            return None
        if isinstance(member, TLiteral) and isinstance(member.value, str):
            values.append(member.value)
            continue
        if isinstance(member, TEnum):
            values.extend(member.values)
            continue
        return None
    seen: set[str] = set()
    ordered: list[str] = []
    for value in values:
        if value not in seen:
            seen.add(value)
            ordered.append(value)
    return tuple(ordered)


def parse_expr(schema: dict[str, Any], where: str) -> TypeExpr:
    if not isinstance(schema, dict):
        raise ValueError(f"{where}: schema is not an object")
    if "$ref" in schema:
        return TRef(_ref_name(schema["$ref"], "schemas"))
    if "enum" in schema:
        values = schema["enum"]
        if not all(isinstance(v, str) for v in values):
            raise ValueError(f"{where}: only string enums are supported")
        return TEnum(tuple(values))
    if "const" in schema:
        value = schema["const"]
        if not isinstance(value, (str, bool, int)):
            raise ValueError(f"{where}: unsupported const {value!r}")
        return TLiteral(value)
    if "anyOf" in schema or "oneOf" in schema:
        members = schema.get("anyOf", schema.get("oneOf"))
        return TUnion(tuple(parse_expr(member, f"{where}.anyOf") for member in members))
    if "allOf" in schema and "type" not in schema:
        raise ValueError(f"{where}: property-level allOf is not supported")
    kind = schema.get("type")
    if isinstance(kind, list):
        members = []
        for item in kind:
            if item == "null":
                members.append(TPrim("null"))
            elif item in ("string", "integer", "boolean", "number"):
                members.append(TPrim("number" if item == "number" else item))
            else:
                raise ValueError(f"{where}: unsupported union type {item!r}")
        return TUnion(tuple(members))
    if kind == "string":
        return TPrim("string")
    if kind == "integer":
        return TPrim("integer", schema.get("minimum"), schema.get("maximum"))
    if kind == "boolean":
        return TPrim("boolean")
    if kind == "array":
        if "items" not in schema:
            raise ValueError(f"{where}: array without items")
        return TArray(parse_expr(schema["items"], f"{where}[]"))
    if kind == "object":
        if "properties" in schema:
            return TInlineObject(tuple(build_fields(schema, where)))
        if isinstance(schema.get("additionalProperties"), dict):
            return TMap(parse_expr(schema["additionalProperties"], f"{where}.additionalProperties"))
        if schema.get("additionalProperties") is False or not schema:
            return TFreeObject()
        return TFreeObject()
    if not schema:
        return TAny()
    raise ValueError(f"{where}: unsupported schema {json.dumps(schema)[:160]}")


def build_fields(owner: dict[str, Any], where: str) -> list[Field]:
    properties = owner.get("properties", {})
    required = set(owner.get("required", ()))
    fields: list[Field] = []
    for json_name, prop_schema in properties.items():
        if not isinstance(prop_schema, dict):
            raise ValueError(f"{where}.{json_name}: property schema is not an object")
        fields.append(
            Field(
                json_name=json_name,
                expr=parse_expr(prop_schema, f"{where}.{json_name}"),
                required=json_name in required,
                description=str(prop_schema.get("description", "")),
            )
        )
    return fields


class SchemaBuilder:
    def __init__(self, spec: Spec, docs: dict[str, str]):
        self.spec = spec
        self.docs = docs
        self._kind_cache: dict[str, str] = {}
        self._object_fields: dict[str, tuple[Field, ...]] = {}
        self._object_required: dict[str, set[str]] = {}

    # -- classification -----------------------------------------------------

    def kind(self, name: str) -> str:
        if name in self._kind_cache:
            return self._kind_cache[name]
        schema = self.spec.schemas[name]
        kind = self._classify(name, schema)
        self._kind_cache[name] = kind
        return kind

    def _classify(self, name: str, schema: dict[str, Any]) -> str:
        if "$ref" in schema:
            return "ref"
        if "enum" in schema:
            if not all(isinstance(v, str) for v in schema["enum"]):
                raise ValueError(f"{name}: only string enums are supported")
            return "enum"
        if "allOf" in schema:
            if schema.get("type") == "array":
                return "array"
            if schema.get("type") == "object" or self._merged_properties(name):
                return "object"
            refs = [part for part in schema["allOf"] if isinstance(part, dict) and "$ref" in part]
            if len(refs) == 1:
                return "ref"
            if schema.get("type") == "object" or "properties" in schema:
                return "object"
            raise ValueError(f"{name}: unsupported allOf composition")
        kind = schema.get("type")
        if isinstance(kind, list):
            return "union"
        if kind == "string" or kind == "integer" or kind == "boolean":
            return "primitive"
        if kind == "array":
            return "array"
        if kind == "object":
            if "properties" in schema:
                return "object"
            if isinstance(schema.get("additionalProperties"), dict):
                return "map"
            if schema.get("additionalProperties") is False:
                return "object"
            return "object"
        if "if" in schema or "then" in schema or "else" in schema or "not" in schema:
            return "constraint"
        if not schema:
            return "constraint"
        raise ValueError(f"{name}: unsupported schema shape {json.dumps(schema)[:160]}")

    # -- object shape (allOf merge) ----------------------------------------

    def _merged_properties(self, name: str) -> dict[str, Any]:
        schema = self.spec.schemas[name]
        merged: dict[str, Any] = {}
        for prop_name, prop_schema in schema.get("properties", {}).items():
            merged[prop_name] = prop_schema
        for part in schema.get("allOf", []):
            if not isinstance(part, dict):
                continue
            if "$ref" in part:
                target = _ref_name(part["$ref"], "schemas")
                if self.kind(target) == "object":
                    for prop_name, prop_schema in self._merged_properties(target).items():
                        merged[prop_name] = prop_schema
                continue
            for prop_name, prop_schema in part.get("properties", {}).items():
                merged[prop_name] = prop_schema
        return merged

    def object_fields(self, name: str) -> tuple[Field, ...]:
        if name in self._object_fields:
            return self._object_fields[name]
        schema = self.spec.schemas[name]
        merged = self._merged_properties(name)
        required = set(schema.get("required", ()))

        def collect_required(node: dict[str, Any], seen: set[str]) -> None:
            required.update(node.get("required", ()))
            for part in node.get("allOf", []):
                if not isinstance(part, dict):
                    continue
                if "$ref" in part:
                    target = _ref_name(part["$ref"], "schemas")
                    if target not in seen and self.kind(target) == "object":
                        seen.add(target)
                        collect_required(self.spec.schemas[target], seen)
                else:
                    required.update(part.get("required", ()))

        collect_required(schema, {name})
        fields = []
        for json_name, prop_schema in merged.items():
            fields.append(
                Field(
                    json_name=json_name,
                    expr=parse_expr(prop_schema, f"{name}.{json_name}"),
                    required=json_name in required,
                    description=str(prop_schema.get("description", "")),
                )
            )
        result = tuple(fields)
        self._object_fields[name] = result
        return result

    # -- definitions --------------------------------------------------------

    def build(self) -> tuple[SchemaDef, ...]:
        defs: list[SchemaDef] = []
        for name in self.spec.schemas:
            kind = self.kind(name)
            schema = self.spec.schemas[name]
            description = self.docs.get(name, "")
            if kind == "object":
                fields = self.object_fields(name)
                defs.append(SchemaDef(name=name, kind="object", description=description, fields=fields))
            elif kind == "enum":
                defs.append(
                    SchemaDef(name=name, kind="enum", description=description, values=tuple(schema["enum"]))
                )
            elif kind == "primitive":
                defs.append(
                    SchemaDef(name=name, kind="primitive", description=description, expr=parse_expr(schema, name))
                )
            elif kind == "array":
                defs.append(
                    SchemaDef(name=name, kind="array", description=description, expr=parse_expr(schema, name))
                )
            elif kind == "ref":
                if "$ref" in schema:
                    target = _ref_name(schema["$ref"], "schemas")
                else:
                    refs = [part["$ref"] for part in schema["allOf"] if isinstance(part, dict) and "$ref" in part]
                    if len(refs) != 1:
                        raise ValueError(f"{name}: allOf alias must reference exactly one schema")
                    target = _ref_name(refs[0], "schemas")
                defs.append(
                    SchemaDef(name=name, kind="ref", description=description, expr=TRef(target))
                )
            elif kind == "union":
                defs.append(
                    SchemaDef(name=name, kind="union", description=description, expr=parse_expr(schema, name))
                )
            elif kind == "map":
                defs.append(
                    SchemaDef(name=name, kind="map", description=description, expr=parse_expr(schema, name))
                )
            elif kind == "constraint":
                defs.append(SchemaDef(name=name, kind="constraint", description=description))
            else:  # pragma: no cover - kind() raises first
                raise ValueError(f"{name}: unhandled kind {kind}")
        return tuple(defs)


def expr_refs(expr: TypeExpr) -> set[str]:
    if isinstance(expr, TRef):
        return {expr.name}
    if isinstance(expr, TArray):
        return expr_refs(expr.item)
    if isinstance(expr, TMap):
        return expr_refs(expr.value)
    if isinstance(expr, TUnion):
        out: set[str] = set()
        for member in expr.members:
            out |= expr_refs(member)
        return out
    if isinstance(expr, TInlineObject):
        out = set()
        for field in expr.fields:
            out |= expr_refs(field.expr)
        return out
    return set()


def schema_dependencies(definition: SchemaDef) -> set[str]:
    if definition.kind == "object":
        out: set[str] = set()
        for field in definition.fields:
            out |= expr_refs(field.expr)
        return out
    if definition.expr is not None:
        return expr_refs(definition.expr)
    return set()


def dependency_order(defs: Sequence[SchemaDef], extra: dict[str, set[str]] | None = None) -> tuple[str, ...]:
    by_name = {d.name: d for d in defs}
    order: list[str] = []
    state: dict[str, int] = {}

    def visit(name: str) -> None:
        mark = state.get(name, 0)
        if mark == 1:
            raise ValueError(f"cyclic schema reference at {name}")
        if mark == 2:
            return
        state[name] = 1
        deps = set(schema_dependencies(by_name[name])) | (extra or {}).get(name, set())
        for dep in sorted(deps):
            if dep in by_name:
                visit(dep)
        state[name] = 2
        order.append(name)

    for definition in defs:
        visit(definition.name)
    return tuple(order)


def build_docs(spec: Spec) -> dict[str, str]:
    docs: dict[str, str] = {}
    for name, schema in spec.schemas.items():
        description = str(schema.get("description", "")).strip()
        if description:
            docs[name] = description

    params_owner: dict[str, list[str]] = {}
    result_owner: dict[str, list[str]] = {}
    for method in spec.methods:
        params_name = _ref_name(method["x-chrix-params-schema"]["$ref"], "schemas")
        result_name = _ref_name(method["result"]["schema"]["$ref"], "schemas")
        params_owner.setdefault(params_name, []).append(method["name"])
        result_owner.setdefault(result_name, []).append(method["name"])
    summaries = {method["name"]: method["summary"] for method in spec.methods}

    for name, methods in params_owner.items():
        if name in docs:
            continue
        if len(methods) == 1:
            docs[name] = f"Parameters for {methods[0]} ({summaries[methods[0]]})."
        else:
            docs[name] = "Parameters shared by " + ", ".join(methods) + "."
    for name, methods in result_owner.items():
        if name in docs:
            continue
        docs[name] = "Result of " + ", ".join(methods) + "."
    for name, schema in spec.schemas.items():
        if name in docs:
            continue
        if "enum" in schema:
            docs[name] = "Allowed values: " + ", ".join(schema["enum"]) + "."
        elif isinstance(schema.get("additionalProperties"), dict):
            docs[name] = "String-keyed map schema."
    # object-level anyOf constraints of the form {required: [field]} -> note.
    for name, schema in spec.schemas.items():
        branches = schema.get("anyOf")
        if not isinstance(branches, list) or not branches:
            continue
        fields: list[str] = []
        for branch in branches:
            if not isinstance(branch, dict) or not isinstance(branch.get("required"), list):
                fields = []
                break
            if len(branch["required"]) != 1 or len(branch) != 1:
                fields = []
                break
            fields.append(branch["required"][0])
        if fields:
            note = "Requires at least one of: " + ", ".join(fields) + "."
            docs[name] = (docs.get(name, "") + " " + note).strip()
    return docs


def build_model(spec: Spec) -> Model:
    docs = build_docs(spec)
    builder = SchemaBuilder(spec, docs)
    definitions = builder.build()
    by_name = {d.name: d for d in definitions}

    aux_defs: list[AuxDef] = []
    aux_owner: dict[str, tuple[str, str]] = {}
    used_names = set(spec.schemas)

    def register_aux(aux: AuxDef, owner: str, field_name: str) -> None:
        if aux.name in used_names:
            raise ValueError(f"auxiliary type name collision: {aux.name}")
        used_names.add(aux.name)
        aux_defs.append(aux)
        aux_owner[aux.name] = (owner, field_name)

    def aux_needed(expr: TypeExpr) -> bool:
        if isinstance(expr, TEnum):
            return True
        if isinstance(expr, TInlineObject):
            return True
        if isinstance(expr, TUnion):
            return is_string_union(expr, by_name) is not None
        if isinstance(expr, TArray):
            return aux_needed(expr.item)
        if isinstance(expr, TMap):
            return aux_needed(expr.value)
        return False

    def collect_aux(expr: TypeExpr, aux_name: str, description: str, owner: str, field_name: str) -> None:
        if isinstance(expr, TEnum):
            register_aux(AuxDef(aux_name, "enum", description, values=expr.values), owner, field_name)
            return
        if isinstance(expr, TUnion):
            values = is_string_union(expr, by_name)
            if values is not None:
                register_aux(AuxDef(aux_name, "enum", description, values=values), owner, field_name)
                return
            return
        if isinstance(expr, TInlineObject):
            nested: list[Field] = []
            for field in expr.fields:
                if aux_needed(field.expr):
                    nested_name = f"{aux_name}{pascal(field.json_name)}"
                    collect_aux(field.expr, nested_name, field.description, owner, field.json_name)
                nested.append(field)
            register_aux(
                AuxDef(aux_name, "object", description or f"Inline object for {owner}.{field_name}.", fields=tuple(nested)),
                owner,
                field_name,
            )
            return
        if isinstance(expr, TArray) and aux_needed(expr.item):
            collect_aux(expr.item, f"{aux_name}Item", description, owner, field_name)
        if isinstance(expr, TMap) and aux_needed(expr.value):
            collect_aux(expr.value, f"{aux_name}Value", description, owner, field_name)

    for definition in definitions:
        if definition.kind != "object":
            continue
        for field in definition.fields:
            if aux_needed(field.expr):
                collect_aux(
                    field.expr,
                    f"{definition.name}{pascal(field.json_name)}",
                    field.description,
                    definition.name,
                    field.json_name,
                )

    # Auxiliary inline objects can reference other schemas; keep Python's eager
    # annotations resolvable by folding those references into the owner's deps.
    extra_deps: dict[str, set[str]] = {}
    for aux in aux_defs:
        owner = aux_owner[aux.name][0]
        for field in aux.fields:
            extra_deps.setdefault(owner, set()).update(expr_refs(field.expr))
    order = dependency_order(definitions, extra_deps)

    methods: list[MethodInfo] = []
    for method in spec.methods:
        params_name = _ref_name(method["x-chrix-params-schema"]["$ref"], "schemas")
        result_name = _ref_name(method["result"]["schema"]["$ref"], "schemas")
        error_names = tuple(_ref_name(error["$ref"], "errors") for error in method["errors"])
        methods.append(
            MethodInfo(
                name=method["name"],
                params_schema=params_name,
                result_schema=result_name,
                work_item=method["x-chrix-work-item"],
                requires=tuple(method["x-chrix-requires"]),
                instance_bound=bool(method.get("x-chrix-instance-bound", False)),
                stream_params=tuple(method.get("x-chrix-stream-params", {}).items()),
                error_names=error_names,
                error_codes=tuple(spec.errors[name]["code"] for name in error_names),
                conditions=tuple(method.get("x-chrix-capability-conditions", ())),
                summary=method["summary"],
            )
        )

    schemas = {
        d.name: SchemaDef(
            name=d.name,
            kind=d.kind,
            description=d.description,
            expr=d.expr,
            fields=d.fields,
            values=d.values,
        )
        for d in definitions
    }
    return Model(
        spec=spec,
        schemas=schemas,
        order=order,
        aux_defs=tuple(aux_defs),
        aux_owner=aux_owner,
        methods=tuple(methods),
    )


# ---------------------------------------------------------------------------
# Naming and text helpers
# ---------------------------------------------------------------------------


def plural(count: int, word: str) -> str:
    return f"{count} {word}" if count == 1 else f"{count} {word}s"


def pascal(text: str) -> str:
    parts = re.split(r"[^0-9A-Za-z]+", text)
    out = "".join(part[:1].upper() + part[1:] for part in parts if part)
    if not out:
        raise ValueError(f"cannot derive an identifier from {text!r}")
    return out


def upper_snake(text: str) -> str:
    value = re.sub(r"[^0-9A-Za-z]+", "_", text)
    value = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", value)
    value = re.sub(r"(?<=[A-Z])(?=[A-Z][a-z])", "_", value)
    value = re.sub(r"_+", "_", value).strip("_")
    return value.upper()


def str_literal(value: str) -> str:
    return json.dumps(value, ensure_ascii=True)


def wrap(text: str, width: int) -> list[str]:
    text = " ".join(text.split())
    if not text:
        return []
    return textwrap.wrap(text, width=max(20, width)) or [text]


def cs_doc(text: str, indent: str = "") -> list[str]:
    if not text:
        return []
    escaped = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("--", "- -")
    lines = wrap(escaped, 108 - len(indent))
    if len(lines) == 1:
        return [f"{indent}/// <summary>{lines[0]}</summary>"]
    out = [f"{indent}/// <summary>"]
    out.extend(f"{indent}/// {line}" for line in lines)
    out.append(f"{indent}/// </summary>")
    return out


def py_doc(text: str, indent: str = "") -> list[str]:
    if not text:
        return []
    safe = text.replace("\\", "\\\\").replace('"""', '\\"\\"\\"')
    if len(safe) <= 100 - len(indent) - 6:
        return [f'{indent}"""{safe}"""']
    lines = wrap(safe, 96 - len(indent))
    return [f'{indent}"""{lines[0]}'] + [f"{indent}{line}" for line in lines[1:]] + [f'{indent}"""']


def py_comment(text: str, indent: str = "") -> list[str]:
    if not text:
        return []
    return [f"{indent}#: {line}" for line in wrap(text, 100 - len(indent))]


def ts_doc(text: str, indent: str = "") -> list[str]:
    if not text:
        return []
    safe = text.replace("*/", "* /")
    lines = wrap(safe, 100 - len(indent) - 3)
    if len(lines) == 1:
        return [f"{indent}/** {lines[0]} */"]
    out = [f"{indent}/**"]
    out.extend(f"{indent} * {line}" for line in lines)
    out.append(f"{indent} */")
    return out


def py_identifier_ok(name: str) -> bool:
    return bool(PY_IDENT_RE.match(name)) and not keyword.iskeyword(name) and not keyword.issoftkeyword(name)


# ---------------------------------------------------------------------------
# C# emitter
# ---------------------------------------------------------------------------


class CSharpEmitter:
    def __init__(self, model: Model):
        self.model = model
        self.spec = model.spec
        self.lines: list[str] = []

    def a(self, line: str = "") -> None:
        self.lines.append(line)

    def emit(self) -> str:
        spec = self.spec
        self.a("// <auto-generated>")
        self.a("//   Generated by tools/machine-codegen.py from api/machine-v1/openrpc.json.")
        self.a(f"//   openrpc.json sha256: {spec.sha256}")
        self.a(
            f"//   OpenRPC {spec.openrpc_version}; protocol major {spec.protocol_major}; "
            f"{len(spec.methods)} methods; {len(spec.schemas)} schemas; {plural(len(spec.notifications), 'notification')}"
        )
        self.a("//   Do not edit by hand. Regenerate with: python -B tools/machine-codegen.py")
        self.a("// </auto-generated>")
        self.a("#nullable enable")
        self.a("")
        self.a("using System;")
        self.a("using System.Collections.Generic;")
        self.a("using System.Text.Json;")
        self.a("using System.Text.Json.Serialization;")
        self.a("")
        self.a("namespace Chrix.Sdk.Generated;")
        self.a("")
        self.emit_protocol()
        self.emit_errors()
        self.emit_capabilities()
        self.emit_schema_types()
        self.emit_schema_registry()
        self.emit_notifications()
        self.emit_methods()
        text = "\n".join(self.lines).rstrip() + "\n"
        return text

    # -- constants ----------------------------------------------------------

    def emit_protocol(self) -> None:
        spec = self.spec
        transport = spec.transport
        local = transport["localPipe"]
        streams = transport["streams"]
        entries: list[tuple[str, str, Any]] = [
            ("string", "OpenRpcVersion", spec.openrpc_version),
            ("string", "ContractVersion", spec.contract_version),
            ("int", "Major", spec.protocol_major),
            ("string", "Rpc", transport["rpc"]),
            ("string", "Params", transport["params"]),
            ("bool", "Batch", transport["batch"]),
            ("string", "InitializeMethod", transport["initializeMethod"]),
            ("string", "StreamOpenMethod", streams["openMethod"]),
            ("string", "StreamCloseMethod", streams["closeMethod"]),
            ("int", "MinFrameBytes", local["minFrameBytes"]),
            ("int", "MaxFrameBytes", local["maxFrameBytes"]),
            ("int", "LengthPrefixBytes", local["lengthPrefixBytes"]),
            ("string", "LengthPrefixType", local["lengthPrefixType"]),
            ("string", "LengthPrefixByteOrder", local["lengthPrefixByteOrder"]),
            ("string", "Encoding", local["encoding"]),
            ("string", "DefaultPipeName", local["defaultName"]),
            ("string", "PipeNameOverride", local["clientOverride"]),
            ("bool", "CurrentUserOnly", local["currentUserOnly"]),
            ("string", "TransmissionMode", local["transmissionMode"]),
            ("string", "StreamFraming", streams["framing"]),
            ("string", "UploadEofBy", streams["uploadEofBy"]),
            ("string", "DownloadEofBy", streams["downloadEofBy"]),
        ]
        self.lines.extend(cs_doc("Transport, framing and envelope constants from x-chrix-transport."))
        self.a("public static class MachineProtocol")
        self.a("{")
        for type_name, member, value in entries:
            if type_name == "string":
                self.a(f"    public const string {member} = {str_literal(value)};")
            elif type_name == "int":
                self.a(f"    public const int {member} = {int(value)};")
            elif type_name == "bool":
                self.a(f"    public const bool {member} = {'true' if value else 'false'};")
            else:  # pragma: no cover
                raise ValueError(type_name)
        self.a("}")
        self.a("")

    def emit_errors(self) -> None:
        self.lines.extend(cs_doc("JSON-RPC and machine API error codes from components.errors."))
        self.a("public static class MachineErrorCodes")
        self.a("{")
        for name, error in self.spec.errors.items():
            self.a(f"    public const int {pascal(name)} = {error['code']};")
        self.a("}")
        self.a("")
        self.lines.extend(cs_doc("One named error declared by components.errors."))
        self.a("public sealed record MachineErrorSpec(string Name, int Code, string Message);")
        self.a("")
        self.lines.extend(cs_doc("All named errors declared by the contract, in contract order."))
        self.a("public static class MachineErrors")
        self.a("{")
        self.a("    public static IReadOnlyList<MachineErrorSpec> All { get; } = new MachineErrorSpec[]")
        self.a("    {")
        for name, error in self.spec.errors.items():
            self.a(
                f"        new MachineErrorSpec({str_literal(name)}, MachineErrorCodes.{pascal(name)}, "
                f"{str_literal(error['message'])}),"
            )
        self.a("    };")
        self.a("}")
        self.a("")

    def emit_capabilities(self) -> None:
        self.lines.extend(cs_doc("A conditional capability requirement keyed on one request parameter."))
        self.a(
            "public sealed record MachineCapabilityCondition(string Param, object EqualsValue, "
            "IReadOnlyList<string> Requires);"
        )
        self.a("")
        self.lines.extend(cs_doc("One handshake capability from x-chrix-capabilities."))
        self.a(
            "public sealed record MachineCapabilitySpec(string Name, string WorkItem, "
            "IReadOnlyList<string> Requires, string Description);"
        )
        self.a("")
        self.lines.extend(cs_doc("Handshake capability names and their declared requirement closure."))
        self.a("public static class MachineCapabilities")
        self.a("{")
        for name in self.spec.capabilities:
            self.a(f"    public const string {pascal(name)} = {str_literal(name)};")
        self.a("")
        self.a("    public static IReadOnlyList<MachineCapabilitySpec> All { get; } = new MachineCapabilitySpec[]")
        self.a("    {")
        for name, capability in self.spec.capabilities.items():
            requires = cs_string_array(capability["requires"])
            self.a(
                f"        new MachineCapabilitySpec({pascal(name)}, {str_literal(capability['workItem'])}, "
                f"{requires}, {str_literal(capability['description'])}),"
            )
        self.a("    };")
        self.a("}")
        self.a("")

    # -- schema types -------------------------------------------------------

    def emit_schema_types(self) -> None:
        for name, definition in self.model.schemas.items():
            if definition.kind == "enum":
                self.emit_enum(name, definition.values, definition.description)
            elif definition.kind == "object":
                aux = [a for a in self.model.aux_defs if self.model.aux_owner[a.name][0] == name]
                for aux_def in aux:
                    if aux_def.kind == "enum":
                        self.emit_enum(aux_def.name, aux_def.values, aux_def.description)
                    else:
                        self.emit_class(aux_def.name, aux_def.fields, aux_def.description)
                self.emit_class(name, definition.fields, definition.description)
            elif definition.kind == "map":
                value_type = self.field_type(definition.expr.value, name + "Value")
                self.lines.extend(cs_doc(definition.description))
                self.a(f"public sealed partial class {name} : Dictionary<string, {value_type}>")
                self.a("{")
                self.a("}")
                self.a("")

    def emit_enum(self, name: str, values: Sequence[str], description: str) -> None:
        members = [pascal(value) for value in values]
        if len(set(members)) != len(members):
            raise ValueError(f"{name}: enum member collision {members}")
        for member in members:
            if not CS_IDENT_RE.match(member) or member in CSHARP_KEYWORDS or member == name:
                raise ValueError(f"{name}: bad enum member {member}")
        self.lines.extend(cs_doc(description))
        self.a(f"[JsonConverter(typeof(JsonStringEnumConverter<{name}>))]")
        self.a(f"public enum {name}")
        self.a("{")
        for value, member in zip(values, members):
            self.a(f"    [JsonStringEnumMemberName({str_literal(value)})]")
            self.a(f"    {member},")
        self.a("}")
        self.a("")

    def emit_class(self, name: str, fields: Sequence[Field], description: str) -> None:
        if not CS_IDENT_RE.match(name) or name in CSHARP_KEYWORDS:
            raise ValueError(f"bad C# type name {name}")
        self.lines.extend(cs_doc(description))
        self.a(f"public sealed partial class {name}")
        self.a("{")
        prop_names: set[str] = set()
        for field in fields:
            prop = pascal(field.json_name)
            if prop == name:
                prop += "Value"
            if prop in prop_names:
                raise ValueError(f"{name}: property collision {prop}")
            if not CS_IDENT_RE.match(prop) or prop in CSHARP_KEYWORDS:
                raise ValueError(f"{name}: bad property name {prop}")
            prop_names.add(prop)
            self.lines.extend(cs_doc(field.description, "    "))
            self.a(f"    [JsonPropertyName({str_literal(field.json_name)})]")
            if isinstance(field.expr, TLiteral):
                value = field.expr.value
                if isinstance(value, bool):
                    self.a(f"    public bool {prop} {{ get; set; }} = {'true' if value else 'false'};")
                elif isinstance(value, int):
                    self.a(f"    public int {prop} {{ get; set; }} = {value};")
                elif isinstance(value, str):
                    self.a(f"    public string {prop} {{ get; set; }} = {str_literal(value)};")
                else:  # pragma: no cover
                    raise ValueError(f"{name}.{field.json_name}: unsupported const {value!r}")
                continue
            type_name = self.field_type(field.expr, f"{name}{pascal(field.json_name)}")
            if field.required:
                self.a(f"    public required {type_name} {prop} {{ get; set; }}")
            else:
                self.a("    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]")
                self.a(f"    public {type_name}? {prop} {{ get; set; }}")
        self.a("}")
        self.a("")

    def field_type(self, expr: TypeExpr, aux_name: str) -> str:
        if isinstance(expr, TRef):
            return self.ref_type(expr.name)
        if isinstance(expr, TPrim):
            if expr.kind == "string":
                return "string"
            if expr.kind == "boolean":
                return "bool"
            if expr.kind == "integer":
                return self.integer_type(expr.minimum, expr.maximum)
            if expr.kind == "null":
                return "JsonElement"
            if expr.kind == "number":
                return "double"
            raise ValueError(f"unsupported primitive {expr.kind}")
        if isinstance(expr, TLiteral):
            value = expr.value
            if isinstance(value, bool):
                return "bool"
            if isinstance(value, int):
                return "int" if INT_MIN <= value <= INT_MAX else "long"
            if isinstance(value, str):
                return "string"
            raise ValueError(f"unsupported literal {value!r}")
        if isinstance(expr, TEnum):
            return aux_name
        if isinstance(expr, TArray):
            return f"IReadOnlyList<{self.field_type(expr.item, aux_name + 'Item')}>"
        if isinstance(expr, TMap):
            return f"Dictionary<string, {self.field_type(expr.value, aux_name + 'Value')}>"
        if isinstance(expr, (TFreeObject, TAny)):
            return "JsonElement"
        if isinstance(expr, TUnion):
            if is_string_union(expr, self.model.schemas) is not None:
                return aux_name
            return "JsonElement"
        if isinstance(expr, TInlineObject):
            return aux_name
        raise ValueError(f"unsupported type expression {expr!r}")

    def integer_type(self, minimum: int | None, maximum: int | None) -> str:
        if maximum is not None and maximum <= INT_MAX and (minimum is None or minimum >= INT_MIN):
            return "int"
        return "long"

    def ref_type(self, name: str) -> str:
        definition = self.model.schemas[name]
        if definition.kind in ("object", "enum", "map"):
            return name
        if definition.kind in ("union", "constraint"):
            return "JsonElement"
        if definition.expr is None:  # pragma: no cover
            raise ValueError(f"{name}: alias without expression")
        return self.field_type(definition.expr, name + "Alias")

    def emit_schema_registry(self) -> None:
        self.lines.extend(cs_doc("Every component schema name mapped to its generated CLR type."))
        self.a("public static class MachineSchemas")
        self.a("{")
        self.a(
            "    public static IReadOnlyDictionary<string, Type> ByName { get; } = "
            "new Dictionary<string, Type>(StringComparer.Ordinal)"
        )
        self.a("    {")
        for name in self.spec.schemas:
            definition = self.model.schemas[name]
            if definition.kind == "object":
                clr = name
            elif definition.kind == "enum":
                clr = name
            elif definition.kind == "map":
                clr = name
            elif definition.kind in ("union", "constraint"):
                clr = "JsonElement"
            else:
                clr = self.ref_type(name)
            self.a(f"        [{str_literal(name)}] = typeof({clr}),")
        self.a("    };")
        self.a("}")
        self.a("")

    # -- notifications and methods ------------------------------------------

    def emit_notifications(self) -> None:
        self.lines.extend(
            cs_doc("A server-to-client JSON-RPC notification declared in x-chrix-notifications.")
        )
        self.a(
            "public sealed record MachineNotificationSpec(string Name, Type ParamsType, "
            "Type EnvelopeType, string WorkItem, string Direction, string Description);"
        )
        self.a("")
        self.lines.extend(cs_doc("Server-to-client notification names and their payload types."))
        self.a("public static class MachineNotifications")
        self.a("{")
        for notification in self.spec.notifications:
            self.a(
                f"    public const string {pascal(notification['name'])} = {str_literal(notification['name'])};"
            )
        self.a("")
        self.a("    public static IReadOnlyList<MachineNotificationSpec> All { get; } = new MachineNotificationSpec[]")
        self.a("    {")
        for notification in self.spec.notifications:
            params_name = _ref_name(notification["params"]["$ref"], "schemas")
            envelope_name = _ref_name(notification["envelope"]["$ref"], "schemas")
            self.a(
                f"        new MachineNotificationSpec({pascal(notification['name'])}, "
                f"typeof({self.ref_type(params_name)}), typeof({self.ref_type(envelope_name)}), "
                f"{str_literal(notification['workItem'])}, {str_literal(notification['direction'])}, "
                f"{str_literal(notification['description'])}),"
            )
        self.a("    };")
        self.a("}")
        self.a("")

    def emit_methods(self) -> None:
        self.lines.extend(
            cs_doc(
                "One callable JSON-RPC method with its typed parameter object, typed result, "
                "capability requirements, stream parameter map and declared error codes."
            )
        )
        self.a("public sealed record MachineMethod(")
        self.a("    string Name,")
        self.a("    Type ParamsType,")
        self.a("    Type ResultType,")
        self.a("    string WorkItem,")
        self.a("    IReadOnlyList<string> Requires,")
        self.a("    bool InstanceBound,")
        self.a("    IReadOnlyDictionary<string, string> StreamParams,")
        self.a("    IReadOnlyList<int> ErrorCodes,")
        self.a("    IReadOnlyList<MachineCapabilityCondition> CapabilityConditions,")
        self.a("    string Summary);")
        self.a("")
        self.lines.extend(cs_doc("Wire method names; values are sent verbatim as the JSON-RPC method."))
        self.a("public static class MachineMethods")
        self.a("{")
        for method in self.model.methods:
            self.lines.extend(cs_doc(method.summary, "    "))
            self.a(f"    public const string {pascal(method.name)} = {str_literal(method.name)};")
        self.a("")
        self.a(
            "    private static readonly IReadOnlyDictionary<string, string> NoStreamParams = "
            "new Dictionary<string, string>(StringComparer.Ordinal);"
        )
        self.a("")
        self.a("    public static IReadOnlyList<MachineMethod> All { get; } = new MachineMethod[]")
        self.a("    {")
        for method in self.model.methods:
            params_type = self.ref_type(method.params_schema)
            result_type = self.ref_type(method.result_schema)
            requires = cs_string_array(method.requires)
            if method.stream_params:
                entries = ", ".join(
                    f"[{str_literal(key)}] = {str_literal(value)}" for key, value in method.stream_params
                )
                stream = f"new Dictionary<string, string>(StringComparer.Ordinal) {{ {entries} }}"
            else:
                stream = "NoStreamParams"
            if method.error_codes:
                codes = "new[] { " + ", ".join(
                    f"MachineErrorCodes.{pascal(name)}" for name in method.error_names
                ) + " }"
            else:
                codes = "Array.Empty<int>()"
            if method.conditions:
                parts = []
                for condition in method.conditions:
                    equals = condition["equals"]
                    if isinstance(equals, bool):
                        equals_text = "true" if equals else "false"
                    elif isinstance(equals, str):
                        equals_text = str_literal(equals)
                    else:  # pragma: no cover
                        raise ValueError(f"unsupported condition value {equals!r}")
                    parts.append(
                        f"new MachineCapabilityCondition({str_literal(condition['param'])}, "
                        f"{equals_text}, {cs_string_array(condition['requires'])})"
                    )
                conditions = "new MachineCapabilityCondition[] { " + ", ".join(parts) + " }"
            else:
                conditions = "Array.Empty<MachineCapabilityCondition>()"
            self.a(
                f"        new MachineMethod({pascal(method.name)}, typeof({params_type}), typeof({result_type}), "
                f"{str_literal(method.work_item)}, {requires}, {'true' if method.instance_bound else 'false'}, "
                f"{stream}, {codes}, {conditions}, {str_literal(method.summary)}),"
            )
        self.a("    };")
        self.a("}")
        return


def cs_string_array(values: Sequence[str]) -> str:
    if not values:
        return "Array.Empty<string>()"
    return "new[] { " + ", ".join(str_literal(value) for value in values) + " }"


# ---------------------------------------------------------------------------
# Python emitter
# ---------------------------------------------------------------------------


class PythonEmitter:
    def __init__(self, model: Model):
        self.model = model
        self.spec = model.spec
        self.lines: list[str] = []
        self.exported: list[str] = []

    def a(self, line: str = "") -> None:
        self.lines.append(line)

    def export(self, name: str) -> None:
        if name not in self.exported:
            self.exported.append(name)

    def emit(self) -> str:
        spec = self.spec
        self.a('"""Generated types for the Chrix Machine API v1 (api/machine-v1/openrpc.json).')
        self.a("")
        self.a("Generated by tools/machine-codegen.py. Do not edit by hand; regenerate with:")
        self.a("    python -B tools/machine-codegen.py")
        self.a("")
        self.a(f"openrpc.json sha256: {spec.sha256}")
        self.a(
            f"OpenRPC {spec.openrpc_version}; protocol major {spec.protocol_major}; "
            f"{len(spec.methods)} methods; {len(spec.schemas)} schemas; {plural(len(spec.notifications), 'notification')}."
        )
        self.a('"""')
        self.a("")
        self.a("from collections.abc import Mapping")
        self.a("from dataclasses import dataclass")
        self.a("from typing import Any, Final, Literal, NotRequired, TypedDict, TypeAlias")
        self.a("")
        self.emit_protocol()
        self.emit_error_codes()
        self.emit_schema_types()
        self.emit_name_classes()
        self.emit_dataclasses()
        self.emit_mappings()
        self.emit_all()
        text = "\n".join(self.lines).rstrip() + "\n"
        # PEP 8: two blank lines before top-level definitions.
        return re.sub(r"\n\n(?=(?:class |@dataclass|__all__))", "\n\n\n", text)

    def emit_protocol(self) -> None:
        spec = self.spec
        transport = spec.transport
        local = transport["localPipe"]
        streams = transport["streams"]
        entries: list[tuple[str, str, Any]] = [
            ("str", "OPENRPC_VERSION", spec.openrpc_version),
            ("str", "CONTRACT_VERSION", spec.contract_version),
            ("int", "MAJOR", spec.protocol_major),
            ("str", "RPC", transport["rpc"]),
            ("str", "PARAMS", transport["params"]),
            ("bool", "BATCH", transport["batch"]),
            ("str", "INITIALIZE_METHOD", transport["initializeMethod"]),
            ("str", "STREAM_OPEN_METHOD", streams["openMethod"]),
            ("str", "STREAM_CLOSE_METHOD", streams["closeMethod"]),
            ("int", "MIN_FRAME_BYTES", local["minFrameBytes"]),
            ("int", "MAX_FRAME_BYTES", local["maxFrameBytes"]),
            ("int", "LENGTH_PREFIX_BYTES", local["lengthPrefixBytes"]),
            ("str", "LENGTH_PREFIX_TYPE", local["lengthPrefixType"]),
            ("str", "LENGTH_PREFIX_BYTE_ORDER", local["lengthPrefixByteOrder"]),
            ("str", "ENCODING", local["encoding"]),
            ("str", "DEFAULT_PIPE_NAME", local["defaultName"]),
            ("str", "PIPE_NAME_OVERRIDE", local["clientOverride"]),
            ("bool", "CURRENT_USER_ONLY", local["currentUserOnly"]),
            ("str", "TRANSMISSION_MODE", local["transmissionMode"]),
            ("str", "STREAM_FRAMING", streams["framing"]),
            ("str", "UPLOAD_EOF_BY", streams["uploadEofBy"]),
            ("str", "DOWNLOAD_EOF_BY", streams["downloadEofBy"]),
        ]
        self.a("class MachineProtocol:")
        self.lines.extend(py_doc("Transport, framing and envelope constants from x-chrix-transport.", "    "))
        self.a("")
        for type_name, member, value in entries:
            if type_name == "str":
                literal = str_literal(value)
            elif type_name == "int":
                literal = str(int(value))
            elif type_name == "bool":
                literal = "True" if value else "False"
            else:  # pragma: no cover
                raise ValueError(type_name)
            self.a(f"    {member}: Final[{type_name}] = {literal}")
        self.a("")
        self.export("MachineProtocol")

    def emit_error_codes(self) -> None:
        self.a("class MachineErrorCodes:")
        self.lines.extend(py_doc("JSON-RPC and machine API error codes from components.errors.", "    "))
        self.a("")
        for name, error in self.spec.errors.items():
            self.a(f"    {upper_snake(name)}: Final[int] = {error['code']}")
        self.a("")
        self.export("MachineErrorCodes")

    # -- schema types -------------------------------------------------------

    def emit_schema_types(self) -> None:
        for name in self.model.order:
            definition = self.model.schemas[name]
            aux = [a for a in self.model.aux_defs if self.model.aux_owner[a.name][0] == name]
            if definition.kind == "object":
                for aux_def in aux:
                    if aux_def.kind == "object":
                        self.emit_typeddict(aux_def.name, aux_def.fields, aux_def.description)
                self.emit_typeddict(name, definition.fields, definition.description)
            elif definition.kind == "enum":
                self.emit_literal_alias(name, definition.values, definition.description)
            elif definition.kind in ("primitive", "array", "ref", "union", "map"):
                self.emit_alias(name, self.type_expr(definition.expr, name), definition.description)
            elif definition.kind == "constraint":
                self.emit_alias(name, "dict[str, Any]", definition.description)
            else:  # pragma: no cover
                raise ValueError(f"{name}: unhandled kind {definition.kind}")

    def emit_typeddict(self, name: str, fields: Sequence[Field], description: str) -> None:
        if not PY_IDENT_RE.match(name) or not py_identifier_ok(name):
            raise ValueError(f"bad Python type name {name}")
        safe = all(py_identifier_ok(field.json_name) for field in fields)
        if safe:
            self.a(f"class {name}(TypedDict):")
            body: list[str] = []
            body.extend(py_doc(description, "    "))
            for field in fields:
                annotation = self.type_expr(field.expr, f"{name}{pascal(field.json_name)}")
                if not field.required:
                    annotation = f"NotRequired[{annotation}]"
                body.append(f"    {field.json_name}: {annotation}")
            if not body:
                body.append("    pass")
            self.lines.extend(body)
            self.a("")
        else:
            if description:
                self.lines.extend(py_comment(description))
            self.a(f"{name} = TypedDict(")
            self.a(f"    {str_literal(name)},")
            self.a("    {")
            for field in fields:
                annotation = self.type_expr(field.expr, f"{name}{pascal(field.json_name)}")
                if not field.required:
                    annotation = f"NotRequired[{annotation}]"
                self.a(f"        {str_literal(field.json_name)}: {annotation},")
            self.a("    },")
            self.a(")")
            self.a("")
        self.export(name)

    def emit_literal_alias(self, name: str, values: Sequence[str], description: str) -> None:
        self.lines.extend(py_comment(description))
        literal = py_literal(values)
        self.a(f"{name}: TypeAlias = {literal}")
        self.a("")
        self.export(name)

    def emit_alias(self, name: str, expr: str, description: str) -> None:
        self.lines.extend(py_comment(description))
        self.a(f"{name}: TypeAlias = {expr}")
        self.a("")
        self.export(name)

    def type_expr(self, expr: TypeExpr, aux_name: str) -> str:
        if isinstance(expr, TRef):
            return expr.name
        if isinstance(expr, TPrim):
            return {"string": "str", "integer": "int", "boolean": "bool", "null": "None", "number": "float"}[
                expr.kind
            ]
        if isinstance(expr, TLiteral):
            return py_literal((expr.value,))
        if isinstance(expr, TEnum):
            return py_literal(expr.values)
        if isinstance(expr, TArray):
            item = self.type_expr(expr.item, aux_name + "Item")
            return f"list[{item}]"
        if isinstance(expr, TMap):
            value = self.type_expr(expr.value, aux_name + "Value")
            return f"dict[str, {value}]"
        if isinstance(expr, TFreeObject):
            return "dict[str, Any]"
        if isinstance(expr, TAny):
            return "Any"
        if isinstance(expr, TUnion):
            return " | ".join(self.type_expr(member, aux_name) for member in expr.members)
        if isinstance(expr, TInlineObject):
            return aux_name
        raise ValueError(f"unsupported type expression {expr!r}")

    # -- name constant classes ---------------------------------------------

    def emit_name_classes(self) -> None:
        self.a("class MachineMethods:")
        self.lines.extend(py_doc("Wire method names; values are sent verbatim as the JSON-RPC method.", "    "))
        self.a("")
        for method in self.model.methods:
            self.a(f"    {upper_snake(method.name)}: Final[str] = {str_literal(method.name)}")
        self.a("")
        self.export("MachineMethods")

        self.a("class MachineCapabilities:")
        self.lines.extend(py_doc("Handshake capability names from x-chrix-capabilities.", "    "))
        self.a("")
        for name in self.spec.capabilities:
            self.a(f"    {upper_snake(name)}: Final[str] = {str_literal(name)}")
        self.a("")
        self.export("MachineCapabilities")

        self.a("class MachineNotifications:")
        self.lines.extend(py_doc("Server-to-client notification names from x-chrix-notifications.", "    "))
        self.a("")
        for notification in self.spec.notifications:
            self.a(
                f"    {upper_snake(notification['name'])}: Final[str] = {str_literal(notification['name'])}"
            )
        self.a("")
        self.export("MachineNotifications")

    # -- metadata dataclasses and mappings ---------------------------------

    def emit_dataclasses(self) -> None:
        self.a("@dataclass(frozen=True, slots=True)")
        self.a("class MachineCapabilityCondition:")
        self.lines.extend(py_doc("A conditional capability requirement keyed on one request parameter.", "    "))
        self.a("")
        self.a("    param: str")
        self.a("    equals: str | bool")
        self.a("    requires: tuple[str, ...]")
        self.a("")
        self.export("MachineCapabilityCondition")

        self.a("@dataclass(frozen=True, slots=True)")
        self.a("class MachineCapabilitySpec:")
        self.lines.extend(py_doc("One handshake capability from x-chrix-capabilities.", "    "))
        self.a("")
        self.a("    name: str")
        self.a("    work_item: str")
        self.a("    requires: tuple[str, ...]")
        self.a("    description: str")
        self.a("")
        self.export("MachineCapabilitySpec")

        self.a("@dataclass(frozen=True, slots=True)")
        self.a("class MachineErrorSpec:")
        self.lines.extend(py_doc("One named error from components.errors.", "    "))
        self.a("")
        self.a("    name: str")
        self.a("    code: int")
        self.a("    message: str")
        self.a("")
        self.export("MachineErrorSpec")

        self.a("@dataclass(frozen=True, slots=True)")
        self.a("class MachineMethodSpec:")
        self.lines.extend(py_doc("One callable JSON-RPC method with its typed parameter and result objects.", "    "))
        self.a("")
        self.a("    name: str")
        self.a("    params: type")
        self.a("    result: type")
        self.a("    work_item: str")
        self.a("    requires: tuple[str, ...]")
        self.a("    instance_bound: bool")
        self.a("    stream_params: Mapping[str, str]")
        self.a("    errors: tuple[int, ...]")
        self.a("    capability_conditions: tuple[MachineCapabilityCondition, ...]")
        self.a("    summary: str")
        self.a("")
        self.export("MachineMethodSpec")

        self.a("@dataclass(frozen=True, slots=True)")
        self.a("class MachineNotificationSpec:")
        self.lines.extend(py_doc("A server-to-client JSON-RPC notification from x-chrix-notifications.", "    "))
        self.a("")
        self.a("    name: str")
        self.a("    direction: str")
        self.a("    params: type")
        self.a("    envelope: type")
        self.a("    work_item: str")
        self.a("    description: str")
        self.a("")
        self.export("MachineNotificationSpec")

    def emit_mappings(self) -> None:
        spec = self.spec
        self.a("MACHINE_CAPABILITIES: Mapping[str, MachineCapabilitySpec] = {")
        for name, capability in spec.capabilities.items():
            requires = py_tuple(capability["requires"])
            self.a(
                f"    MachineCapabilities.{upper_snake(name)}: MachineCapabilitySpec("
                f"MachineCapabilities.{upper_snake(name)}, {str_literal(capability['workItem'])}, "
                f"{requires}, {str_literal(capability['description'])}),"
            )
        self.a("}")
        self.a("")
        self.export("MACHINE_CAPABILITIES")

        self.a("MACHINE_ERRORS: Mapping[str, MachineErrorSpec] = {")
        for name, error in spec.errors.items():
            self.a(
                f"    {str_literal(name)}: MachineErrorSpec({str_literal(name)}, "
                f"MachineErrorCodes.{upper_snake(name)}, {str_literal(error['message'])}),"
            )
        self.a("}")
        self.a("")
        self.export("MACHINE_ERRORS")

        self.a("MACHINE_EVENT_KIND_CAPABILITIES: Mapping[str, str] = {")
        for kind, capability in spec.event_kind_capabilities.items():
            self.a(
                f"    {str_literal(kind)}: MachineCapabilities.{upper_snake(capability)},"
            )
        self.a("}")
        self.a("")
        self.export("MACHINE_EVENT_KIND_CAPABILITIES")

        self.a("MACHINE_SCHEMAS: Mapping[str, object] = {")
        for name in spec.schemas:
            self.a(f"    {str_literal(name)}: {name},")
        self.a("}")
        self.a("")
        self.export("MACHINE_SCHEMAS")

        self.a("MACHINE_NOTIFICATIONS: Mapping[str, MachineNotificationSpec] = {")
        for notification in spec.notifications:
            params_name = _ref_name(notification["params"]["$ref"], "schemas")
            envelope_name = _ref_name(notification["envelope"]["$ref"], "schemas")
            const = f"MachineNotifications.{upper_snake(notification['name'])}"
            self.a(f"    {const}: MachineNotificationSpec(")
            self.a(f"        name={const},")
            self.a(f"        direction={str_literal(notification['direction'])},")
            self.a(f"        params={params_name},")
            self.a(f"        envelope={envelope_name},")
            self.a(f"        work_item={str_literal(notification['workItem'])},")
            self.a(f"        description={str_literal(notification['description'])},")
            self.a("    ),")
        self.a("}")
        self.a("")
        self.export("MACHINE_NOTIFICATIONS")

        self.a("MACHINE_METHODS: Mapping[str, MachineMethodSpec] = {")
        for method in self.model.methods:
            const = f"MachineMethods.{upper_snake(method.name)}"
            self.a(f"    {const}: MachineMethodSpec(")
            self.a(f"        name={const},")
            self.a(f"        params={method.params_schema},")
            self.a(f"        result={method.result_schema},")
            self.a(f"        work_item={str_literal(method.work_item)},")
            self.a(f"        requires={py_tuple(method.requires)},")
            self.a(f"        instance_bound={'True' if method.instance_bound else 'False'},")
            if method.stream_params:
                items = ", ".join(
                    f"{str_literal(key)}: {str_literal(value)}" for key, value in method.stream_params
                )
                self.a(f"        stream_params={{{items}}},")
            else:
                self.a("        stream_params={},")
            if method.error_names:
                error_codes = [f"MachineErrorCodes.{upper_snake(name)}" for name in method.error_names]
                if len(error_codes) == 1:
                    self.a(f"        errors=({error_codes[0]},),")
                else:
                    self.a(f"        errors=({', '.join(error_codes)}),")
            else:
                self.a("        errors=(),")
            if method.conditions:
                self.a("        capability_conditions=(")
                for condition in method.conditions:
                    equals = condition["equals"]
                    if isinstance(equals, bool):
                        equals_text = "True" if equals else "False"
                    elif isinstance(equals, str):
                        equals_text = str_literal(equals)
                    else:  # pragma: no cover
                        raise ValueError(f"unsupported condition value {equals!r}")
                    self.a(
                        f"            MachineCapabilityCondition("
                        f"{str_literal(condition['param'])}, {equals_text}, "
                        f"{py_tuple(condition['requires'])}),"
                    )
                self.a("        ),")
            else:
                self.a("        capability_conditions=(),")
            self.a(f"        summary={str_literal(method.summary)},")
            self.a("    ),")
        self.a("}")
        self.a("")
        self.export("MACHINE_METHODS")

    def emit_all(self) -> None:
        self.a("__all__ = [")
        for name in self.exported:
            self.a(f"    {str_literal(name)},")
        self.a("]")
        self.a("")


def py_literal(values: Sequence[Any]) -> str:
    inner = ", ".join(
        ("True" if value else "False") if isinstance(value, bool) else str_literal(value) if isinstance(value, str) else str(value)
        for value in values
    )
    return f"Literal[{inner}]"


def py_tuple(values: Sequence[str]) -> str:
    if not values:
        return "()"
    if len(values) == 1:
        return f"({str_literal(values[0])},)"
    return "(" + ", ".join(str_literal(value) for value in values) + ")"


# ---------------------------------------------------------------------------
# TypeScript emitter
# ---------------------------------------------------------------------------


class TypeScriptEmitter:
    def __init__(self, model: Model):
        self.model = model
        self.spec = model.spec
        self.lines: list[str] = []

    def a(self, line: str = "") -> None:
        self.lines.append(line)

    def emit(self) -> str:
        spec = self.spec
        self.a("/**")
        self.a(" * Generated TypeScript declarations for the Chrix Machine API v1")
        self.a(" * (api/machine-v1/openrpc.json).")
        self.a(" *")
        self.a(" * Generated by tools/machine-codegen.py. Do not edit by hand; regenerate with:")
        self.a(" *     python -B tools/machine-codegen.py")
        self.a(" *")
        self.a(f" * openrpc.json sha256: {spec.sha256}")
        self.a(
            f" * OpenRPC {spec.openrpc_version}; protocol major {spec.protocol_major}; "
            f"{len(spec.methods)} methods; {len(spec.schemas)} schemas; {plural(len(spec.notifications), 'notification')}."
        )
        self.a(" */")
        self.a("")
        self.emit_protocol()
        self.emit_errors()
        self.emit_capabilities()
        self.emit_schema_types()
        self.emit_methods()
        self.emit_notifications()
        return "\n".join(self.lines).rstrip() + "\n"

    def emit_protocol(self) -> None:
        spec = self.spec
        transport = spec.transport
        local = transport["localPipe"]
        streams = transport["streams"]
        self.lines.extend(ts_doc("Transport, framing and envelope constants from x-chrix-transport."))
        self.a("export interface MachineProtocol {")
        self.a(f"  readonly openrpc: {str_literal(spec.openrpc_version)};")
        self.a(f"  readonly contractVersion: {str_literal(spec.contract_version)};")
        self.a(f"  readonly major: {int(spec.protocol_major)};")
        self.a(f"  readonly rpc: {str_literal(transport['rpc'])};")
        self.a(f"  readonly params: {str_literal(transport['params'])};")
        self.a(f"  readonly batch: {'true' if transport['batch'] else 'false'};")
        self.a(f"  readonly initializeMethod: {str_literal(transport['initializeMethod'])};")
        self.a(f"  readonly streamOpenMethod: {str_literal(streams['openMethod'])};")
        self.a(f"  readonly streamCloseMethod: {str_literal(streams['closeMethod'])};")
        self.a(f"  readonly minFrameBytes: {int(local['minFrameBytes'])};")
        self.a(f"  readonly maxFrameBytes: {int(local['maxFrameBytes'])};")
        self.a(f"  readonly lengthPrefixBytes: {int(local['lengthPrefixBytes'])};")
        self.a(f"  readonly lengthPrefixType: {str_literal(local['lengthPrefixType'])};")
        self.a(f"  readonly lengthPrefixByteOrder: {str_literal(local['lengthPrefixByteOrder'])};")
        self.a(f"  readonly encoding: {str_literal(local['encoding'])};")
        self.a(f"  readonly defaultPipeName: {str_literal(local['defaultName'])};")
        self.a(f"  readonly pipeNameOverride: {str_literal(local['clientOverride'])};")
        self.a(f"  readonly currentUserOnly: {'true' if local['currentUserOnly'] else 'false'};")
        self.a(f"  readonly transmissionMode: {str_literal(local['transmissionMode'])};")
        self.a(f"  readonly streamFraming: {str_literal(streams['framing'])};")
        self.a(f"  readonly uploadEofBy: {str_literal(streams['uploadEofBy'])};")
        self.a(f"  readonly downloadEofBy: {str_literal(streams['downloadEofBy'])};")
        self.a("}")
        self.a("")

    def emit_errors(self) -> None:
        names = list(self.spec.errors)
        self.lines.extend(ts_doc("JSON-RPC and machine API error names from components.errors."))
        self.emit_union_alias("MachineErrorName", [str_literal(n) for n in names])
        self.lines.extend(ts_doc("JSON-RPC and machine API error codes from components.errors."))
        self.emit_union_alias("MachineErrorCode", [str(int(self.spec.errors[n]["code"])) for n in names])
        self.lines.extend(ts_doc("Error name to code and default message."))
        self.a("export interface MachineErrorMap {")
        for name in names:
            error = self.spec.errors[name]
            self.a(
                f"  readonly {ts_property_key(name)}: "
                f"{{ readonly code: {int(error['code'])}; readonly message: {str_literal(error['message'])} }};"
            )
        self.a("}")
        self.a("")

    def emit_capabilities(self) -> None:
        names = list(self.spec.capabilities)
        self.lines.extend(ts_doc("Handshake capability names from x-chrix-capabilities."))
        self.emit_union_alias("MachineCapabilityName", [str_literal(n) for n in names])
        work_items = list(self.spec.work_items)
        self.lines.extend(ts_doc("Work item identifiers from x-chrix-work-items."))
        self.emit_union_alias("MachineWorkItem", [str_literal(n) for n in work_items])
        self.lines.extend(ts_doc("One handshake capability and its declared requirement closure."))
        self.a("export interface MachineCapabilitySpec {")
        self.a("  readonly name: MachineCapabilityName;")
        self.a("  readonly workItem: MachineWorkItem;")
        self.a("  readonly requires: readonly MachineCapabilityName[];")
        self.a("  readonly description: string;")
        self.a("}")
        self.a("")
        self.lines.extend(ts_doc("Capability name to declared requirements and description."))
        self.a("export interface MachineCapabilityMap {")
        for name, capability in self.spec.capabilities.items():
            requires = ts_tuple_literal(capability["requires"])
            self.a(
                f"  readonly {ts_property_key(name)}: {{ readonly workItem: {str_literal(capability['workItem'])}; "
                f"readonly requires: {requires}; readonly description: {str_literal(capability['description'])} }};"
            )
        self.a("}")
        self.a("")
        self.lines.extend(ts_doc("Event kind to capability mapping from x-chrix-event-kind-capabilities."))
        self.a("export interface MachineEventKindCapabilities {")
        for kind, capability in self.spec.event_kind_capabilities.items():
            self.a(f"  readonly {ts_property_key(kind)}: {str_literal(capability)};")
        self.a("}")
        self.a("")

    def emit_union_alias(self, name: str, values: Sequence[str]) -> None:
        single = f"export type {name} = " + " | ".join(values) + ";"
        if len(single) <= 100 and len(values) <= 3:
            self.a(single)
        else:
            self.a(f"export type {name} =")
            for index, value in enumerate(values):
                suffix = ";" if index == len(values) - 1 else ""
                self.a(f"  | {value}{suffix}")
        self.a("")

    def emit_schema_types(self) -> None:
        for name, definition in self.model.schemas.items():
            if definition.kind == "object":
                self.emit_interface(name, definition.fields, definition.description)
            elif definition.kind == "enum":
                self.lines.extend(ts_doc(definition.description))
                self.emit_union_alias(name, [str_literal(value) for value in definition.values])
            elif definition.kind == "primitive":
                self.lines.extend(ts_doc(definition.description))
                self.a(f"export type {name} = {self.type_expr(definition.expr)};")
                self.a("")
            elif definition.kind == "array":
                self.lines.extend(ts_doc(definition.description))
                self.a(f"export type {name} = {self.type_expr(definition.expr)};")
                self.a("")
            elif definition.kind == "ref":
                self.lines.extend(ts_doc(definition.description))
                self.a(f"export type {name} = {definition.expr.name};")
                self.a("")
            elif definition.kind == "union":
                self.lines.extend(ts_doc(definition.description))
                members = [self.type_expr(member) for member in definition.expr.members]
                self.emit_union_alias(name, members)
            elif definition.kind == "map":
                self.lines.extend(ts_doc(definition.description))
                self.a(f"export type {name} = {self.type_expr(definition.expr)};")
                self.a("")
            elif definition.kind == "constraint":
                self.lines.extend(ts_doc(definition.description or "Constraint-only schema; no standalone wire object."))
                self.a(f"export type {name} = Record<string, unknown>;")
                self.a("")
            else:  # pragma: no cover
                raise ValueError(f"{name}: unhandled kind {definition.kind}")

    def emit_interface(self, name: str, fields: Sequence[Field], description: str) -> None:
        if not TS_IDENT_RE.match(name):
            raise ValueError(f"bad TypeScript type name {name}")
        self.lines.extend(ts_doc(description))
        if not fields:
            self.a(f"export type {name} = Record<string, never>;")
            self.a("")
            return
        self.a(f"export interface {name} {{")
        for field in fields:
            key = ts_property_key(field.json_name)
            self.lines.extend(ts_doc(field.description, "  "))
            optional = "" if field.required else "?"
            if isinstance(field.expr, TInlineObject):
                self.a(f"  {key}{optional}: {{")
                for nested in field.expr.fields:
                    nested_key = ts_property_key(nested.json_name)
                    self.lines.extend(ts_doc(nested.description, "    "))
                    nested_optional = "" if nested.required else "?"
                    self.a(f"    {nested_key}{nested_optional}: {self.type_expr(nested.expr)};")
                self.a("  };")
            else:
                self.a(f"  {key}{optional}: {self.type_expr(field.expr)};")
        self.a("}")
        self.a("")

    def type_expr(self, expr: TypeExpr) -> str:
        if isinstance(expr, TRef):
            return expr.name
        if isinstance(expr, TPrim):
            return {
                "string": "string",
                "integer": "number",
                "boolean": "boolean",
                "null": "null",
                "number": "number",
            }[expr.kind]
        if isinstance(expr, TLiteral):
            value = expr.value
            if isinstance(value, bool):
                return "true" if value else "false"
            if isinstance(value, int):
                return str(value)
            if isinstance(value, str):
                return str_literal(value)
            raise ValueError(f"unsupported literal {value!r}")
        if isinstance(expr, TEnum):
            return " | ".join(str_literal(value) for value in expr.values)
        if isinstance(expr, TArray):
            item = self.type_expr(expr.item)
            if isinstance(expr.item, TUnion):
                return f"({item})[]"
            return f"{item}[]"
        if isinstance(expr, TMap):
            return f"{{ [key: string]: {self.type_expr(expr.value)} }}"
        if isinstance(expr, TFreeObject):
            return "Record<string, unknown>"
        if isinstance(expr, TAny):
            return "unknown"
        if isinstance(expr, TUnion):
            return " | ".join(self.type_expr(member) for member in expr.members)
        if isinstance(expr, TInlineObject):
            inner = "; ".join(
                f"{ts_property_key(f.json_name)}{'' if f.required else '?'}: {self.type_expr(f.expr)}"
                for f in expr.fields
            )
            return "{ " + inner + " }"
        raise ValueError(f"unsupported type expression {expr!r}")

    # -- method map ---------------------------------------------------------

    def emit_methods(self) -> None:
        self.lines.extend(ts_doc("A conditional capability requirement keyed on one request parameter."))
        self.a("export interface MachineCapabilityCondition {")
        self.a("  readonly param: string;")
        self.a("  readonly equals: string | boolean;")
        self.a("  readonly requires: readonly MachineCapabilityName[];")
        self.a("}")
        self.a("")
        self.lines.extend(
            ts_doc(
                "Every callable wire method: parameter object, result type, capability requirements, "
                "instance guard, raw stream parameters, declared errors and capability conditions."
            )
        )
        self.a("export interface MachineMethodMap {")
        for method in self.model.methods:
            self.lines.extend(ts_doc(method.summary, "  "))
            self.a(f"  readonly {str_literal(method.name)}: {{")
            self.a(f"    readonly params: {method.params_schema};")
            self.a(f"    readonly result: {method.result_schema};")
            self.a(f"    readonly workItem: {str_literal(method.work_item)};")
            self.a(f"    readonly requires: {ts_tuple_literal(method.requires)};")
            self.a(f"    readonly instanceBound: {'true' if method.instance_bound else 'false'};")
            if method.stream_params:
                entries = " ".join(
                    f"readonly {ts_property_key(key)}: {str_literal(value)};"
                    for key, value in method.stream_params
                )
                self.a(f"    readonly streamParams: {{ {entries} }};")
            else:
                self.a("    readonly streamParams: Record<string, never>;")
            self.a(f"    readonly errors: {ts_tuple_literal(method.error_names)};")
            if method.conditions:
                self.a("    readonly capabilityConditions: readonly [")
                for condition in method.conditions:
                    equals = condition["equals"]
                    if isinstance(equals, bool):
                        equals_text = "true" if equals else "false"
                    elif isinstance(equals, str):
                        equals_text = str_literal(equals)
                    else:  # pragma: no cover
                        raise ValueError(f"unsupported condition value {equals!r}")
                    self.a(
                        f"      {{ readonly param: {str_literal(condition['param'])}; "
                        f"readonly equals: {equals_text}; "
                        f"readonly requires: {ts_tuple_literal(condition['requires'])} }},"
                    )
                self.a("    ];")
            else:
                self.a("    readonly capabilityConditions: readonly [];")
            self.a("  };")
        self.a("}")
        self.a("")
        self.a("export type MachineMethodName = keyof MachineMethodMap;")
        self.a("export type MachineMethodSpec<M extends MachineMethodName> = MachineMethodMap[M];")
        self.a("export type MachineMethodParams<M extends MachineMethodName> = MachineMethodMap[M][\"params\"];")
        self.a("export type MachineMethodResult<M extends MachineMethodName> = MachineMethodMap[M][\"result\"];")
        self.a("export type MachineStreamParams<M extends MachineMethodName> = MachineMethodMap[M][\"streamParams\"];")
        self.a("")

    def emit_notifications(self) -> None:
        self.lines.extend(ts_doc("Server-to-client JSON-RPC notifications declared in x-chrix-notifications."))
        self.a("export interface MachineNotificationMap {")
        for notification in self.spec.notifications:
            self.lines.extend(ts_doc(notification["description"], "  "))
            self.a(f"  readonly {str_literal(notification['name'])}: {{")
            self.a(f"    readonly params: {_ref_name(notification['params']['$ref'], 'schemas')};")
            self.a(f"    readonly envelope: {_ref_name(notification['envelope']['$ref'], 'schemas')};")
            self.a(f"    readonly workItem: {str_literal(notification['workItem'])};")
            self.a(f"    readonly direction: {str_literal(notification['direction'])};")
            self.a("  };")
        self.a("}")
        self.a("")
        self.a("export type MachineNotificationName = keyof MachineNotificationMap;")
        self.a(
            "export type MachineNotificationParams<N extends MachineNotificationName> = "
            "MachineNotificationMap[N][\"params\"];"
        )
        self.a(
            "export type MachineNotificationEnvelope<N extends MachineNotificationName> = "
            "MachineNotificationMap[N][\"envelope\"];"
        )
        self.a("")


def ts_property_key(name: str) -> str:
    if TS_IDENT_RE.match(name) and name not in TS_RESERVED:
        return name
    return str_literal(name)


def ts_tuple_literal(values: Sequence[str]) -> str:
    if not values:
        return "readonly []"
    return "readonly [" + ", ".join(str_literal(value) for value in values) + "]"


# ---------------------------------------------------------------------------
# Validation, generation and CLI
# ---------------------------------------------------------------------------


def render(model: Model) -> dict[Path, str]:
    return {
        DOTNET_PATH: CSharpEmitter(model).emit(),
        PYTHON_PATH: PythonEmitter(model).emit(),
        TYPESCRIPT_PATH: TypeScriptEmitter(model).emit(),
    }


def verify_coverage(model: Model, rendered: dict[Path, str]) -> None:
    """Every contract member must be visible in every generated file."""
    spec = model.spec
    for path, text in rendered.items():
        label = path.name
        for method in model.methods:
            if str_literal(method.name) not in text:
                raise AssertionError(f"{label}: missing method {method.name}")
        for name in spec.schemas:
            pattern = rf"(?<![A-Za-z0-9_]){re.escape(name)}(?![A-Za-z0-9_])"
            if not re.search(pattern, text):
                raise AssertionError(f"{label}: missing schema type {name}")
        for name in spec.capabilities:
            if str_literal(name) not in text:
                raise AssertionError(f"{label}: missing capability {name}")
        for name in spec.errors:
            if str_literal(name) not in text:
                raise AssertionError(f"{label}: missing error {name}")
        for notification in spec.notifications:
            if str_literal(notification["name"]) not in text:
                raise AssertionError(f"{label}: missing notification {notification['name']}")
        if path == DOTNET_PATH:
            wanted_aux = [aux.name for aux in model.aux_defs]
        elif path == PYTHON_PATH:
            wanted_aux = [aux.name for aux in model.aux_defs if aux.kind == "object"]
        else:
            wanted_aux = []
        for aux_name in wanted_aux:
            pattern = rf"(?<![A-Za-z0-9_]){re.escape(aux_name)}(?![A-Za-z0-9_])"
            if not re.search(pattern, text):
                raise AssertionError(f"{label}: missing auxiliary type {aux_name}")


def summary_line(model: Model) -> str:
    spec = model.spec
    return (
        f"machine-codegen: {len(spec.methods)} methods, {len(spec.schemas)} schemas, "
        f"{plural(len(spec.notifications), 'notification')}, {len(spec.capabilities)} capabilities, "
        f"{len(spec.errors)} errors (openrpc.json sha256 {spec.sha256})"
    )


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--check", action="store_true", help="verify generated files without rewriting them")
    args = parser.parse_args(argv)

    spec = load_spec(OPENRPC_PATH)
    model = build_model(spec)
    rendered = render(model)
    verify_coverage(model, rendered)

    if args.check:
        stale: list[str] = []
        for path, text in rendered.items():
            expected = text.encode("utf-8")
            if not path.exists():
                stale.append(f"{path.relative_to(ROOT)}: missing")
            elif path.read_bytes() != expected:
                stale.append(f"{path.relative_to(ROOT)}: stale")
        if stale:
            for item in stale:
                print(f"machine-codegen: {item}", file=sys.stderr)
            print("machine-codegen: generated SDK types are out of date; run python -B tools/machine-codegen.py", file=sys.stderr)
            return 1
        print(summary_line(model) + "; 3 generated files up to date")
        return 0

    for path, text in rendered.items():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(text.encode("utf-8"))
        print(f"machine-codegen: wrote {path.relative_to(ROOT)} ({len(text.encode('utf-8'))} bytes)")
    print(summary_line(model))
    return 0


if __name__ == "__main__":
    sys.exit(main())
