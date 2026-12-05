#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""incierge.gate.selfcheck — Pre-commit Quality and Governance Gate Engine.

Enforces Rule 5 (prevention of empty judgments / false green) and
falsifiability rules across agentic codebases. Zero external dependencies.
"""
from __future__ import annotations

import ast
import os
import pathlib
import re
import sys
from typing import Dict, List, Optional, Any

# Population building regex (functions that aggregate files/items)
POPULATION_BUILD = re.compile(
    r"\bglob\(|rglob\(|listdir\(|readlines\(\)|splitlines\(\)(?!\s*\[)|check_output\(|"
    r"\bfor .* in .*(?:\bglob\(|\brglob\(|\biterdir\(|\bwalk\()"
)

# Empty distinction vocabulary (explicit handling of unmeasurable/unscannable vs 0 hits).
# The Japanese alternatives are input-matching data: they recognise that vocabulary in scanned source files.
EMPTY_DISTINCT = re.compile(
    r"Unmeasurable|unmeasurable|測れな|判定不能|not_applicable|not_executed|"
    r"NOT_IN_STATE|undetermined|unscannable|never read as zero|走査不能|0 件と読ま|0件と読ま|空を.*緑"
)

# Tautological comparison patterns
TAUTOLOGICAL_ASSERT = re.compile(
    r"assert\s+(?:True|1\s*==\s*1|0\s*==\s*0)\b"
)


def check_empty_judgement(file_path: pathlib.Path | str) -> Dict[str, Any]:
    """Check a single python file for Rule 5 empty judgment compliance."""
    p = pathlib.Path(file_path).resolve()
    if not p.is_file():
        return {
            "path": str(p),
            "verdict": "unmeasurable",
            "why": "target file does not exist: unmeasurable (never read as zero findings)",
        }

    try:
        content = p.read_text(encoding="utf-8", errors="replace")
    except OSError as err:
        return {
            "path": str(p),
            "verdict": "unmeasurable",
            "why": f"target file could not be read: unmeasurable (never read as zero findings): {err}",
        }

    if not POPULATION_BUILD.search(content):
        return {
            "path": str(p),
            "verdict": "not_applicable",
            "why": "builds no population (no empty-set judgement to make)",
        }

    if EMPTY_DISTINCT.search(content):
        return {
            "path": str(p),
            "verdict": "conforms",
            "why": "the vocabulary that separates an empty result from an unmeasurable one is explicit",
        }

    return {
        "path": str(p),
        "verdict": "violates",
        "why": "builds a population but does not separate an empty result from an unmeasurable one (state explicitly that unmeasurable is never read as zero)",
    }


def check_tautological(file_path: pathlib.Path | str) -> List[Dict[str, Any]]:
    """Scan a python file for tautological assertions."""
    p = pathlib.Path(file_path).resolve()
    if not p.is_file():
        return [{"line": 0, "why": "file does not exist: unmeasurable (never read as zero findings)"}]

    findings = []
    try:
        content = p.read_text(encoding="utf-8", errors="replace")
        lines = content.splitlines()
    except OSError as err:
        return [{"line": 0, "why": f"read failed: unmeasurable (never read as zero findings): {err}"}]

    for idx, line in enumerate(lines, 1):
        if TAUTOLOGICAL_ASSERT.search(line):
            findings.append({
                "line": idx,
                "text": line.strip(),
                "why": "tautological assertion (can never fail)",
            })

    return findings


def check_precommit(target_files: List[pathlib.Path | str]) -> Dict[str, Any]:
    """Run full self-check across a list of target Python files."""
    if not target_files:
        return {
            "passed": True,
            "violations": [],
            "unmeasurable": [],
            "targets": [],
            "summary": "0 target files (not_applicable, which is not the same as no problem)",
        }

    violations: List[str] = []
    unmeasurable: List[str] = []
    validated_targets: List[str] = []

    for tf in target_files:
        p = pathlib.Path(tf).resolve()
        if not p.is_file():
            unmeasurable.append(f"{p.name}: file does not exist: unmeasurable (never read as zero findings)")
            continue

        validated_targets.append(str(p))

        # 1. Rule 5 Empty judgment check
        ej = check_empty_judgement(p)
        if ej["verdict"] == "violates":
            violations.append(f"[empty-judgement] {p.name} — {ej['why']}")
        elif ej["verdict"] == "unmeasurable":
            unmeasurable.append(f"{p.name}: {ej['why']}")

        # 2. Tautological check
        taut_findings = check_tautological(p)
        for f in taut_findings:
            if "unmeasurable" in f["why"]:
                unmeasurable.append(f"{p.name}: {f['why']}")
            else:
                violations.append(f"[tautological] {p.name}:{f['line']} — {f['why']}")

    passed = (len(violations) == 0 and len(unmeasurable) == 0)
    return {
        "passed": passed,
        "violations": violations,
        "unmeasurable": unmeasurable,
        "targets": validated_targets,
        "summary": f"{len(validated_targets)} targets / {len(violations)} violations / {len(unmeasurable)} unmeasurable",
    }
