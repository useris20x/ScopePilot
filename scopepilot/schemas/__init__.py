"""Bundled JSON schemas and a small stdlib validator.

Schemas ship as package data (scopepilot/schemas/*.schema.json) and use a
subset of JSON Schema draft 2020-12 that this module validates without
dependencies:

    type, properties, required, additionalProperties, items, enum, const,
    minLength, pattern, minItems, minimum, default

`default` is applied while validating: validate() returns a deep copy of the
document with declared defaults filled in (e.g. a critic finding without
`severity` gets "P2"). Unknown keywords ($schema, $id, title, description)
are annotations and ignored.

Usage:
    from scopepilot import schemas
    doc = schemas.validate("worker_report", report_dict)
"""

import copy
import json
import re
from importlib import resources

from ..errors import ScopePilotError

SCHEMA_SUFFIX = ".schema.json"


class ValidationError(ScopePilotError):
    pass


def available():
    """Names of bundled schemas, e.g. ["critic_verdict", "plan", ...]."""
    out = []
    for entry in resources.files(__package__).iterdir():
        if entry.name.endswith(SCHEMA_SUFFIX):
            out.append(entry.name[:-len(SCHEMA_SUFFIX)])
    return sorted(out)


def load_schema(name):
    """Load a bundled schema by name ("plan") or filename
    ("plan.schema.json")."""
    if not name.endswith(SCHEMA_SUFFIX):
        name = name + SCHEMA_SUFFIX
    ref = resources.files(__package__).joinpath(name)
    if not ref.is_file():
        raise ValidationError(f"unknown schema {name}")
    return json.loads(ref.read_text())


def validate(schema, doc):
    """Validate doc against a bundled schema name or a schema dict.

    Returns a deep copy of doc with `default` values applied. Raises
    ValidationError listing every violation found."""
    if isinstance(schema, str):
        schema = load_schema(schema)
    inst = copy.deepcopy(doc)
    errors = []
    _check(schema, inst, "$", errors)
    if errors:
        raise ValidationError(
            f"{len(errors)} schema violation(s): " + "; ".join(errors))
    return inst


_TYPES = {
    "object": dict,
    "array": list,
    "string": str,
    "integer": int,
    "number": (int, float),
    "boolean": bool,
    "null": type(None),
}


def _type_ok(expected, inst):
    types = expected if isinstance(expected, list) else [expected]
    if isinstance(inst, bool):
        # bool is an int subclass but never a valid integer/number here
        return "boolean" in types
    return any(isinstance(inst, _TYPES[t]) for t in types)


def _json_eq(a, b):
    """JSON value equality: a boolean is not a number (true is not 1),
    recursively for nested objects and arrays."""
    if isinstance(a, bool) or isinstance(b, bool):
        return a is b
    if isinstance(a, dict) and isinstance(b, dict):
        return a.keys() == b.keys() and all(
            _json_eq(a[k], b[k]) for k in a)
    if isinstance(a, list) and isinstance(b, list):
        return len(a) == len(b) and all(
            _json_eq(x, y) for x, y in zip(a, b))
    return a == b


def _check(schema, inst, path, errors):
    if "const" in schema and not _json_eq(inst, schema["const"]):
        errors.append(f"{path}: must be {schema['const']!r}")
        return
    if "enum" in schema and not any(
            _json_eq(inst, v) for v in schema["enum"]):
        errors.append(f"{path}: {inst!r} not in {schema['enum']}")
        return
    if "type" in schema and not _type_ok(schema["type"], inst):
        errors.append(f"{path}: expected {schema['type']}, "
                      f"got {type(inst).__name__}")
        return
    if isinstance(inst, dict):
        for key in schema.get("required", ()):
            if key not in inst:
                errors.append(f"{path}.{key}: required")
        props = schema.get("properties", {})
        extra = schema.get("additionalProperties", True)
        for key, val in inst.items():
            if key in props:
                _check(props[key], val, f"{path}.{key}", errors)
            elif extra is False:
                errors.append(f"{path}.{key}: unexpected property")
            elif isinstance(extra, dict):
                _check(extra, val, f"{path}.{key}", errors)
        for key, sub in props.items():
            if key not in inst and "default" in sub:
                inst[key] = copy.deepcopy(sub["default"])
    if isinstance(inst, list):
        if "minItems" in schema and len(inst) < schema["minItems"]:
            errors.append(f"{path}: needs >= {schema['minItems']} item(s)")
        if "items" in schema:
            for i, val in enumerate(inst):
                _check(schema["items"], val, f"{path}[{i}]", errors)
    if isinstance(inst, str):
        if "minLength" in schema and len(inst) < schema["minLength"]:
            errors.append(f"{path}: shorter than {schema['minLength']}")
        if "pattern" in schema and not re.search(schema["pattern"], inst):
            errors.append(f"{path}: {inst!r} fails /{schema['pattern']}/")
    if isinstance(inst, (int, float)) and not isinstance(inst, bool):
        if "minimum" in schema and inst < schema["minimum"]:
            errors.append(f"{path}: below minimum {schema['minimum']}")
