# SPDX-License-Identifier: GPL-2.0-or-later
"""Minimal JSON Schema validator (draft 2020-12 subset), zero dependencies.

Used by the Machine API v1 contract tests to validate every request/response
against the schemas declared in api/machine-v1/openrpc.json, so a fake server
cannot pass by returning hand-shaped objects that drift from the contract.

Supported keywords: $ref (local JSON pointers), type (string or list),
enum, const, properties, required, additionalProperties, minProperties,
maxProperties, items, prefixItems, minItems, maxItems, uniqueItems,
minLength, maxLength, pattern, minimum, maximum, exclusiveMinimum,
exclusiveMaximum, multipleOf, allOf, anyOf, oneOf, not, if/then/else,
nullable.  Unknown keywords (including x-* extensions) are ignored.
"""

from __future__ import annotations

import re
from typing import Any

__all__ = ["Validator", "json_equal", "type_name"]


def type_name(value: Any) -> str:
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


def json_equal(a: Any, b: Any) -> bool:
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


def _type_matches(value: Any, expected: str) -> bool:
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


def _short(value: Any, limit: int = 80) -> str:
    text = repr(value)
    return text if len(text) <= limit else text[: limit - 3] + "..."


class Validator:
    def __init__(self, root: dict):
        self.root = root
        self._ref_cache: dict[str, Any] = {}

    # -- $ref resolution --
    def pointer(self, ref: str) -> Any:
        if ref in self._ref_cache:
            return self._ref_cache[ref]
        if not ref.startswith("#"):
            raise ValueError(f"only local $ref supported, got {ref!r}")
        node: Any = self.root
        for raw in ref[2:].split("/") if ref != "#" else []:
            token = raw.replace("~1", "/").replace("~0", "~")
            if isinstance(node, list):
                node = node[int(token)]
            elif isinstance(node, dict):
                if token not in node:
                    raise KeyError(f"$ref {ref!r}: missing {token!r}")
                node = node[token]
            else:
                raise KeyError(f"$ref {ref!r}: cannot descend into {type(node).__name__}")
        self._ref_cache[ref] = node
        return node

    def resolve(self, schema: Any, depth: int = 0) -> Any:
        """Follow a chain of $refs (sibling keywords are kept by the caller)."""
        seen = set()
        while isinstance(schema, dict) and "$ref" in schema and depth < 32:
            ref = schema["$ref"]
            if ref in seen:
                raise ValueError(f"cyclic $ref {ref!r}")
            seen.add(ref)
            target = self.pointer(ref)
            if len(schema) == 1:
                schema = target
            else:
                merged = dict(target)
                merged.update({k: v for k, v in schema.items() if k != "$ref"})
                schema = merged
        return schema

    # -- public API --
    def validate(self, instance: Any, schema: Any, path: str = "$") -> list[str]:
        errors: list[str] = []
        self._check(instance, schema, path, errors, 0)
        return errors

    def is_valid(self, instance: Any, schema: Any) -> bool:
        return not self.validate(instance, schema)

    # -- core --
    def _check(self, value: Any, schema: Any, path: str, errors: list[str], depth: int) -> None:
        if depth > 64:
            errors.append(f"{path}: schema nesting too deep (cycle?)")
            return
        if schema is True or schema is None:
            return
        if schema is False:
            errors.append(f"{path}: no value allowed here (schema false), got {_short(value)}")
            return
        if not isinstance(schema, dict):
            errors.append(f"{path}: invalid schema node {type(schema).__name__}")
            return
        schema = self.resolve(schema)
        if schema is True or schema is False:
            self._check(value, schema, path, errors, depth + 1)
            return
        if not isinstance(schema, dict):
            errors.append(f"{path}: invalid schema node {type(schema).__name__}")
            return

        if schema.get("nullable") is True and value is None:
            return

        if "type" in schema:
            expected = schema["type"]
            allowed = expected if isinstance(expected, list) else [expected]
            if not any(_type_matches(value, t) for t in allowed):
                errors.append(
                    f"{path}: expected {'/'.join(allowed)}, got {type_name(value)} ({_short(value)})"
                )
                return

        if "const" in schema and not json_equal(value, schema["const"]):
            errors.append(f"{path}: expected const {_short(schema['const'])}, got {_short(value)}")
        if "enum" in schema and not any(json_equal(value, option) for option in schema["enum"]):
            errors.append(f"{path}: {_short(value)} not in enum {_short(schema['enum'], 120)}")

        if isinstance(value, str):
            self._check_string(value, schema, path, errors)
        elif isinstance(value, (int, float)) and not isinstance(value, bool):
            self._check_number(value, schema, path, errors)
        elif isinstance(value, list):
            self._check_array(value, schema, path, errors, depth)
        elif isinstance(value, dict):
            self._check_object(value, schema, path, errors, depth)

        self._check_combinators(value, schema, path, errors, depth)

    def _check_string(self, value: str, schema: dict, path: str, errors: list[str]) -> None:
        if "minLength" in schema and len(value) < schema["minLength"]:
            errors.append(f"{path}: string length {len(value)} < minLength {schema['minLength']}")
        if "maxLength" in schema and len(value) > schema["maxLength"]:
            errors.append(f"{path}: string length {len(value)} > maxLength {schema['maxLength']}")
        if "pattern" in schema:
            try:
                if re.search(schema["pattern"], value) is None:
                    errors.append(f"{path}: {_short(value)} does not match pattern {schema['pattern']!r}")
            except re.error as exc:
                errors.append(f"{path}: invalid pattern {schema['pattern']!r}: {exc}")

    def _check_number(self, value: float, schema: dict, path: str, errors: list[str]) -> None:
        if "minimum" in schema and value < schema["minimum"]:
            errors.append(f"{path}: {value} < minimum {schema['minimum']}")
        if "maximum" in schema and value > schema["maximum"]:
            errors.append(f"{path}: {value} > maximum {schema['maximum']}")
        if "exclusiveMinimum" in schema and value <= schema["exclusiveMinimum"]:
            errors.append(f"{path}: {value} <= exclusiveMinimum {schema['exclusiveMinimum']}")
        if "exclusiveMaximum" in schema and value >= schema["exclusiveMaximum"]:
            errors.append(f"{path}: {value} >= exclusiveMaximum {schema['exclusiveMaximum']}")
        if "multipleOf" in schema:
            step = schema["multipleOf"]
            if step and abs((value / step) - round(value / step)) > 1e-9:
                errors.append(f"{path}: {value} is not a multiple of {step}")

    def _check_array(self, value: list, schema: dict, path: str, errors: list[str], depth: int) -> None:
        if "minItems" in schema and len(value) < schema["minItems"]:
            errors.append(f"{path}: array length {len(value)} < minItems {schema['minItems']}")
        if "maxItems" in schema and len(value) > schema["maxItems"]:
            errors.append(f"{path}: array length {len(value)} > maxItems {schema['maxItems']}")
        if schema.get("uniqueItems"):
            for i in range(len(value)):
                for j in range(i + 1, len(value)):
                    if json_equal(value[i], value[j]):
                        errors.append(f"{path}[{j}]: duplicate item (uniqueItems) equal to [{i}]")
                        break
        items = schema.get("items")
        prefix = schema.get("prefixItems")
        if isinstance(items, list):
            prefix = items
            items = None
        if isinstance(prefix, list):
            for i, sub in enumerate(prefix[: len(value)]):
                self._check(value[i], sub, f"{path}[{i}]", errors, depth + 1)
            start = len(prefix)
        else:
            start = 0
        if isinstance(items, (dict, bool)):
            for i in range(start, len(value)):
                self._check(value[i], items, f"{path}[{i}]", errors, depth + 1)

    def _check_object(self, value: dict, schema: dict, path: str, errors: list[str], depth: int) -> None:
        props = schema.get("properties") or {}
        required = schema.get("required") or []
        for key in required:
            if key not in value:
                errors.append(f"{path}: missing required property {key!r}")
        if "minProperties" in schema and len(value) < schema["minProperties"]:
            errors.append(f"{path}: {len(value)} properties < minProperties {schema['minProperties']}")
        if "maxProperties" in schema and len(value) > schema["maxProperties"]:
            errors.append(f"{path}: {len(value)} properties > maxProperties {schema['maxProperties']}")
        additional = schema.get("additionalProperties", True)
        patterns = schema.get("patternProperties") or {}
        for key, item in value.items():
            if key in props:
                self._check(item, props[key], f"{path}.{key}", errors, depth + 1)
                continue
            matched = False
            for pattern, sub in patterns.items():
                if re.search(pattern, key):
                    matched = True
                    self._check(item, sub, f"{path}.{key}", errors, depth + 1)
            if matched:
                continue
            if additional is False:
                errors.append(f"{path}: unexpected property {key!r}")
            elif isinstance(additional, dict):
                self._check(item, additional, f"{path}.{key}", errors, depth + 1)

    def _check_combinators(self, value: Any, schema: dict, path: str, errors: list[str], depth: int) -> None:
        if "allOf" in schema:
            for i, sub in enumerate(schema["allOf"]):
                self._check(value, sub, path, errors, depth + 1)
        if "anyOf" in schema:
            branches = [self.validate(value, sub) for sub in schema["anyOf"]]
            if not any(not b for b in branches):
                errors.append(f"{path}: matches none of anyOf ({len(branches)} branches)")
        if "oneOf" in schema:
            ok = 0
            for sub in schema["oneOf"]:
                if not self.validate(value, sub):
                    ok += 1
            if ok != 1:
                errors.append(f"{path}: matches {ok} of oneOf branches (expected exactly 1)")
        if "not" in schema:
            if not self.validate(value, schema["not"]):
                errors.append(f"{path}: value must not match 'not' schema")
        if "if" in schema:
            if not self.validate(value, schema["if"]):
                if "then" in schema:
                    self._check(value, schema["then"], path, errors, depth + 1)
            elif "else" in schema:
                self._check(value, schema["else"], path, errors, depth + 1)
