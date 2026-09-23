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

# Empty distinction vocabulary (explicit handling of unmeasurable/unscannable vs 0 hits)
EMPTY_DISTINCT = re.compile(
    r"Unmeasurable|unmeasurable|測れな|判定不能|not_applicable|not_executed|"
    r"NOT_IN_STATE|undetermined|走査不能|0 件と読ま|0件と読ま|空を.*緑"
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
            "why": "対象ファイルが存在せず走査不能 (0 件と読まない)",
        }

    try:
        content = p.read_text(encoding="utf-8", errors="replace")
    except OSError as err:
        return {
            "path": str(p),
            "verdict": "unmeasurable",
            "why": f"ファイル読み取り失敗につき走査不能 (0 件と読まない): {err}",
        }

    if not POPULATION_BUILD.search(content):
        return {
            "path": str(p),
            "verdict": "not_applicable",
            "why": "母集団を組み立てていない (空判定を持たない)",
        }

    if EMPTY_DISTINCT.search(content):
        return {
            "path": str(p),
            "verdict": "conforms",
            "why": "空と走査不能を区別する規約語彙が明示されている",
        }

    return {
        "path": str(p),
        "verdict": "violates",
        "why": "母集団を組むのに、空と走査不能を区別していない (走査不能/0 件と読まないの明示が必要)",
    }


def check_tautological(file_path: pathlib.Path | str) -> List[Dict[str, Any]]:
    """Scan a python file for tautological assertions."""
    p = pathlib.Path(file_path).resolve()
    if not p.is_file():
        return [{"line": 0, "why": "ファイルが存在せず走査不能 (0 件と読まない)"}]

    findings = []
    try:
        content = p.read_text(encoding="utf-8", errors="replace")
        lines = content.splitlines()
    except OSError as err:
        return [{"line": 0, "why": f"読み取り失敗につき走査不能 (0 件と読まない): {err}"}]

    for idx, line in enumerate(lines, 1):
        if TAUTOLOGICAL_ASSERT.search(line):
            findings.append({
                "line": idx,
                "text": line.strip(),
                "why": "恒真・自明なアサーション (落ちない仮説) を検出",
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
            "summary": "対象ファイル 0 本 (not_applicable であって『問題なし』ではない)",
        }

    violations: List[str] = []
    unmeasurable: List[str] = []
    validated_targets: List[str] = []

    for tf in target_files:
        p = pathlib.Path(tf).resolve()
        if not p.is_file():
            unmeasurable.append(f"{p.name}: ファイルが存在せず走査不能 (0 件と読まない)")
            continue

        validated_targets.append(str(p))

        # 1. Rule 5 Empty judgment check
        ej = check_empty_judgement(p)
        if ej["verdict"] == "violates":
            violations.append(f"[空判定] {p.name} — {ej['why']}")
        elif ej["verdict"] == "unmeasurable":
            unmeasurable.append(f"{p.name}: {ej['why']}")

        # 2. Tautological check
        taut_findings = check_tautological(p)
        for f in taut_findings:
            if "走査不能" in f["why"]:
                unmeasurable.append(f"{p.name}: {f['why']}")
            else:
                violations.append(f"[恒真] {p.name}:{f['line']} — {f['why']}")

    passed = (len(violations) == 0 and len(unmeasurable) == 0)
    return {
        "passed": passed,
        "violations": violations,
        "unmeasurable": unmeasurable,
        "targets": validated_targets,
        "summary": f"対象 {len(validated_targets)} 本 / 違反 {len(violations)} / 判定不能 {len(unmeasurable)}",
    }
