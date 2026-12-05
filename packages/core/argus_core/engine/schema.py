"""JSON-Schema validation for agent/tool inputs and outputs (Draft 2020-12, the `jsonschema` package).

Schemas are checked when a spec is registered (an invalid schema is a registration error, never a runtime surprise) and may not use `$ref`
(remote or local), `$dynamicRef`, `$id` or `$anchor`: a schema is a self-contained, bounded description. Instances are bounded too.
"""
from __future__ import annotations

import json
from typing import Any

from jsonschema import Draft202012Validator  # type: ignore[import-untyped]
from jsonschema.exceptions import SchemaError as _JsonSchemaError  # type: ignore[import-untyped]

from ..errors import ValidationError

MAX_SCHEMA_BYTES = 16 * 1024
MAX_INSTANCE_BYTES = 256 * 1024
MAX_DEPTH = 16
_FORBIDDEN = ("$ref", "$dynamicRef", "$recursiveRef", "$id", "$anchor", "$dynamicAnchor")


def _walk(node: Any, depth: int = 0) -> None:
    if depth > MAX_DEPTH:
        raise ValidationError("schema is nested too deeply")
    if isinstance(node, dict):
        for k, v in node.items():
            if k in _FORBIDDEN:
                raise ValidationError(f"schema keyword {k!r} is not allowed (schemas must be self-contained)")
            _walk(v, depth + 1)
    elif isinstance(node, list):
        for v in node:
            _walk(v, depth + 1)


def canonical(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def check_schema(schema: Any) -> dict:
    """Returns the schema when it is a valid, bounded, self-contained object schema; raises ValidationError otherwise."""
    if not isinstance(schema, dict) or schema.get("type") != "object":
        raise ValidationError("a schema must be a JSON object with type 'object'")
    try:
        text = canonical(schema)
    except (TypeError, ValueError) as e:
        raise ValidationError(f"schema is not JSON-serialisable: {e}") from None
    if len(text.encode()) > MAX_SCHEMA_BYTES:
        raise ValidationError("schema is too large")
    _walk(schema)
    try:
        Draft202012Validator.check_schema(schema)
    except _JsonSchemaError as e:
        raise ValidationError(f"invalid JSON schema: {e.message[:200]}") from None
    if "additionalProperties" not in schema:
        raise ValidationError("the top-level object schema must state additionalProperties explicitly (false for strict contracts)")
    if schema.get("additionalProperties") is not False and "properties" in schema:
        raise ValidationError("an object schema with properties must set additionalProperties to false (strict contracts)")
    return schema


def validate_instance(schema: dict, instance: Any) -> list[str]:
    """Error messages (empty list = valid). Messages carry the JSON path and the rule, never the offending VALUE (values can be evidence content)."""
    try:
        text = canonical(instance)
    except (TypeError, ValueError):
        return ["instance is not JSON-serialisable"]
    if len(text.encode()) > MAX_INSTANCE_BYTES:
        return ["instance is too large"]
    errs = []
    for e in sorted(Draft202012Validator(schema).iter_errors(instance), key=lambda e: [str(p) for p in e.absolute_path]):
        path = "/" + "/".join(str(p) for p in e.absolute_path)
        errs.append(f"{path}: violates '{e.validator}'")
        if len(errs) >= 10:
            break
    return errs
