#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Outcome-contract evidence reader (stdlib only). No execution, launch or authority grant.

The Rust kernel calls ``decode`` (strict JSON: duplicate keys and NaN / Infinity are refused) on an
outcome contract, and ``observe`` on an evidence predicate. ``observe`` answers ``satisfied`` /
``unsatisfied`` / ``unknown`` and never reads a missing file, a stale record, a changed subject or a
foreign producer as success. Hashes bind content; they do not attest truth against a writer that
controls both the ledger and the evidence.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
from pathlib import Path
import re


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=False,
                                    separators=(",", ":"), allow_nan=False).encode()).hexdigest()


def contract_digest(contract):
    return digest({k: v for k, v in contract.items() if k != "authority"})


def local(root, name):
    if not isinstance(name, str) or not name or Path(name).is_absolute():
        raise ValueError("relative_path_required")
    p = (root / name).resolve()
    if not p.is_relative_to(root.resolve()):
        raise ValueError("path_outside_repo")
    return p


def decode(raw):
    def pairs(items):
        out = {}
        for k, v in items:
            if k in out:
                raise ValueError("duplicate_json_key")
            out[k] = v
        return out
    return json.loads(raw, object_pairs_hook=pairs,
                      parse_constant=lambda s: (_ for _ in ()).throw(ValueError(s)))


def read(path):
    return decode(path.read_bytes())


def atomic(path, obj):
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, "w") as f:
            json.dump(obj, f, ensure_ascii=False, indent=2, allow_nan=False)
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def stamp():
    return dt.datetime.now(dt.timezone.utc).isoformat()


def pointer(value, ptr):
    if not isinstance(ptr, str) or not ptr.startswith("/"):
        raise ValueError("json_pointer_required")
    for raw in ptr[1:].split("/"):
        if re.search(r"~(?![01])", raw):
            raise ValueError("bad_pointer_escape")
        key = raw.replace("~1", "/").replace("~0", "~")
        if isinstance(value, list):
            if not re.fullmatch(r"0|[1-9][0-9]*", key):
                raise ValueError("bad_array_index")
            value = value[int(key)]
        else:
            value = value[key]
    return value


def check_spec(root, spec):
    if not isinstance(spec, dict) or set(spec) != {"path", "pointer", "equals", "max_age_seconds", "producer", "subjects"}:
        raise ValueError("invalid_predicate")
    local(root, spec["path"])
    if not isinstance(spec["pointer"], str) or not spec["pointer"].startswith("/"):
        raise ValueError("json_pointer_required")
    if type(spec["max_age_seconds"]) is not int or spec["max_age_seconds"] <= 0:
        raise ValueError("positive_freshness_required")
    if not isinstance(spec["producer"], str) or not spec["producer"].strip():
        raise ValueError("producer_required")
    if not isinstance(spec["subjects"], list) or not spec["subjects"]:
        raise ValueError("evidence_subjects_required")
    for subject in spec["subjects"]:
        local(root, subject)


def observe(root, spec, project, now=None):
    """True/False/unknown are different. Missing files/keys are never success."""
    try:
        check_spec(root, spec)
        p = local(root, spec["path"])
        raw = p.read_bytes()
        obj = decode(raw)
        if obj.get("project") != project or obj.get("producer") != spec["producer"]:
            raise ValueError("evidence_attribution_mismatch")
        when = dt.datetime.fromisoformat(obj["observed_at"].replace("Z", "+00:00"))
        if when.tzinfo is None:
            raise ValueError("timestamp_timezone_required")
        age = ((now or dt.datetime.now(dt.timezone.utc)) - when).total_seconds()
        if age < -5 or age > spec["max_age_seconds"]:
            raise ValueError("stale_or_future_evidence")
        rec_subjects = obj.get("subjects")
        if not isinstance(rec_subjects, dict):
            raise ValueError("evidence_subject_changed")
        for subject in dict.fromkeys([*spec["subjects"], *rec_subjects]):
            if rec_subjects.get(subject) != hashlib.sha256(local(root, subject).read_bytes()).hexdigest():
                raise ValueError("evidence_subject_changed")
        actual = pointer(obj, spec["pointer"])
        # JSON true must not compare equal to the number 1, including nested values.
        ok = digest(actual) == digest(spec["equals"])
        return {"state": "satisfied" if ok else "unsatisfied", "path": spec["path"],
                "sha256": hashlib.sha256(raw).hexdigest(), "observed_at": obj["observed_at"]}
    except (OSError, ValueError, KeyError, TypeError, IndexError, AttributeError) as exc:
        return {"state": "unknown", "reason": str(exc), "path": spec.get("path", "")}


