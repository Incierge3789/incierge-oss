# -*- coding: utf-8 -*-
"""A small JSON Schema checker for the tests (the package has no runtime dependencies, and neither do its tests).

Supports the keywords the schemas in this repository use: $ref (local), type, enum, const, required, properties,
additionalProperties, items, minItems, maxItems, uniqueItems, minLength, maxLength, pattern, minimum, maximum, not,
anyOf, oneOf, allOf, if/then. An unsupported keyword is an error, never a silent pass.
"""
from __future__ import annotations

import re

KNOWN = {"$schema", "$id", "$comment", "$ref", "$defs", "definitions", "title", "description", "type", "enum", "const",
         "required", "properties", "additionalProperties", "items", "minItems", "maxItems", "uniqueItems", "minLength",
         "maxLength", "pattern", "minimum", "maximum", "not", "anyOf", "oneOf", "allOf", "if", "then", "default",
         "examples", "format", "contentMediaType"}
TYPES = {"object": dict, "array": list, "string": str, "boolean": bool, "null": type(None)}


def _is(value, t):
    if t == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if t == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if t == "boolean":
        return isinstance(value, bool)
    return isinstance(value, TYPES[t]) and not (t in ("object", "array", "string") and isinstance(value, bool))


def _resolve(ref, root):
    if not ref.startswith("#/"):
        raise ValueError("unsupported $ref %r" % ref)
    node = root
    for part in ref[2:].split("/"):
        node = node[part.replace("~1", "/").replace("~0", "~")]
    return node


def errors(value, schema, root=None, path="$"):
    """Every violation of ``schema`` by ``value`` as a list of strings (empty = valid)."""
    root = root if root is not None else schema
    if schema is True:
        return []
    if schema is False:
        return ["%s: schema is false" % path]
    unknown = {k for k in schema if k not in KNOWN and not k.startswith("x-")}
    if unknown:
        raise ValueError("unsupported schema keyword(s) %s at %s" % (sorted(unknown), path))
    errs = []
    if "$ref" in schema:
        errs += errors(value, _resolve(schema["$ref"], root), root, path)
    if "type" in schema:
        types = schema["type"] if isinstance(schema["type"], list) else [schema["type"]]
        if not any(_is(value, t) for t in types):
            return errs + ["%s: expected type %s, got %s" % (path, types, type(value).__name__)]
    if "enum" in schema and value not in schema["enum"]:
        errs.append("%s: %r not in enum %r" % (path, value, schema["enum"]))
    if "const" in schema and value != schema["const"]:
        errs.append("%s: %r != const %r" % (path, value, schema["const"]))
    if isinstance(value, str):
        if "minLength" in schema and len(value) < schema["minLength"]:
            errs.append("%s: shorter than %d" % (path, schema["minLength"]))
        if "maxLength" in schema and len(value) > schema["maxLength"]:
            errs.append("%s: longer than %d (%d)" % (path, schema["maxLength"], len(value)))
        if "pattern" in schema and not re.search(schema["pattern"], value):
            errs.append("%s: does not match %s" % (path, schema["pattern"]))
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if "minimum" in schema and value < schema["minimum"]:
            errs.append("%s: below minimum" % path)
        if "maximum" in schema and value > schema["maximum"]:
            errs.append("%s: above maximum" % path)
    if isinstance(value, list):
        if "minItems" in schema and len(value) < schema["minItems"]:
            errs.append("%s: fewer than %d items" % (path, schema["minItems"]))
        if "maxItems" in schema and len(value) > schema["maxItems"]:
            errs.append("%s: more than %d items (%d)" % (path, schema["maxItems"], len(value)))
        if schema.get("uniqueItems") and len({repr(v) for v in value}) != len(value):
            errs.append("%s: items are not unique" % path)
        if "items" in schema:
            for i, v in enumerate(value):
                errs += errors(v, schema["items"], root, "%s[%d]" % (path, i))
    if isinstance(value, dict):
        for k in schema.get("required", []):
            if k not in value:
                errs.append("%s: missing required %r" % (path, k))
        props = schema.get("properties", {})
        for k, sub in props.items():
            if k in value:
                errs += errors(value[k], sub, root, "%s.%s" % (path, k))
        if schema.get("additionalProperties") is False:
            for k in value:
                if k not in props:
                    errs.append("%s: unexpected property %r" % (path, k))
        elif isinstance(schema.get("additionalProperties"), dict):
            for k in value:
                if k not in props:
                    errs += errors(value[k], schema["additionalProperties"], root, "%s.%s" % (path, k))
    if "not" in schema and not errors(value, schema["not"], root, path):
        errs.append("%s: matches a forbidden schema" % path)
    if "anyOf" in schema and not any(not errors(value, s, root, path) for s in schema["anyOf"]):
        errs.append("%s: matches none of anyOf" % path)
    if "oneOf" in schema and sum(1 for s in schema["oneOf"] if not errors(value, s, root, path)) != 1:
        errs.append("%s: does not match exactly one of oneOf" % path)
    for s in schema.get("allOf", []):
        errs += errors(value, s, root, path)
    if "if" in schema and not errors(value, schema["if"], root, path) and "then" in schema:
        errs += errors(value, schema["then"], root, path)
    return errs


def valid(value, schema):
    return not errors(value, schema)
