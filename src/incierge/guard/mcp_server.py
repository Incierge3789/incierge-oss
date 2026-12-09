#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""incierge.guard.mcp_server — Full 12-Tool Guard MCP JSON-RPC 2.0 Server.

Provides machine-enforced Layer-0 Corrigibility and Zero-Human-Intervention tools
to Claude Code, Cursor, Codex, Antigravity, and local agents over stdio:
1. `incierge_check_edit_safety`
2. `incierge_record_decision`
3. `incierge_precommit_check`
4. `incierge_evaluate_question`
5. `incierge_evaluate_zero_touch_gate`
6. `incierge_govern_tool_call`
7. `incierge_sandbox_evaluate`
"""
from __future__ import annotations

import contextlib
import datetime as dt
import hashlib
import json
import os
import pathlib
import re
import sys
import time
from typing import Any, Dict, Iterator, List, Optional, Sequence, TextIO

try:  # POSIX file locking
    import fcntl
except ImportError:  # pragma: no cover - exercised on Windows
    fcntl = None  # type: ignore[assignment]

try:  # Windows native file locking
    import msvcrt
except ImportError:  # pragma: no cover - exercised on POSIX
    msvcrt = None  # type: ignore[assignment]

from incierge.gate.selfcheck import check_precommit
from incierge.sandbox.interceptor import evaluate_command

PROTECTED_PATH_PREFIXES: tuple[str, ...] = (
    "policy/",
    "adr/",
    "ARCHITECTURE.md",
    "OWNERSHIP.md",
    "DISPOSITION.md",
    "MANIFEST.yaml",
    "COMMERCIAL_BOUNDARY.md",
    "TRADEMARK.md",
    "CLA.md",
    "LICENSE",
)

ALLOWED_HUMAN_NOTIFICATION_CONDITIONS: tuple[str, ...] = (
    "billing",
    "external_attack_or_emergency",
    "external_publish_final_step",
    "identity_auth",
)

HUMAN_NOTIFICATION_PATTERNS: Dict[str, tuple[str, ...]] = {
    "billing": ("課金", "決済", "有料", "billing", "payment", "stripe", "subscription"),
    "external_attack_or_emergency": (
        "外部攻撃",
        "不正アクセス",
        "緊急停止",
        "external attack",
        "intrusion",
        "breach",
        "emergency",
    ),
    "external_publish_final_step": (
        "外部公開",
        "public repository",
        "pypi upload",
        "npm publish",
        "external publish final step",
    ),
    "identity_auth": (
        "本人確認",
        "2段階認証",
        "otp",
        "passkey",
        "mfa",
        "totp",
        "リカバリーコード",
        "秘密鍵",
    ),
}

UNNECESSARY_QUESTION_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"進めて(?:も)?よろしいですか"),
    re.compile(r"進めて(?:も)?よいですか"),
    re.compile(r"修正して(?:も)?よいですか"),
    re.compile(r"続けますか"),
    re.compile(r"どちらにし(?:ます|ましょう)か"),
    re.compile(r"should i proceed", re.IGNORECASE),
    re.compile(r"would you like me to continue", re.IGNORECASE),
    re.compile(r"shall i go ahead", re.IGNORECASE),
    re.compile(r"may i proceed", re.IGNORECASE),
)


def _normalize_rel_path(repo_root: pathlib.Path, file_path: str) -> str:
    raw = pathlib.Path(file_path)
    try:
        resolved = (repo_root / raw).resolve() if not raw.is_absolute() else raw.resolve()
        return resolved.relative_to(repo_root.resolve()).as_posix()
    except ValueError:
        return raw.as_posix().lstrip("./")


def is_protected_path(rel_path: str) -> bool:
    norm = rel_path.replace("\\", "/").strip().lstrip("./")
    for prefix in PROTECTED_PATH_PREFIXES:
        if prefix.endswith("/"):
            if norm.startswith(prefix) or norm == prefix.rstrip("/"):
                return True
        elif norm == prefix:
            return True
    return False


def _row_digest(row: Dict[str, Any]) -> str:
    payload = {k: v for k, v in row.items() if k != "digest"}
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]


def verify_decision_hash_chain(ledger_path: pathlib.Path) -> Dict[str, Any]:
    """Verify hash-chained `decision_log.jsonl`. Missing file is reported explicitly, never confused with broken."""
    if not ledger_path.is_file():
        return {"valid": True, "exists": False, "count": 0, "reason": "ledger_not_created_yet"}
    lines = [ln for ln in ledger_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    expected_prev = "0" * 16
    records: List[Dict[str, Any]] = []
    for idx, ln in enumerate(lines, 1):
        try:
            obj = json.loads(ln)
        except ValueError as exc:
            return {"valid": False, "exists": True, "count": idx, "reason": f"invalid_json_line_{idx}: {exc}"}
        if not isinstance(obj, dict):
            return {"valid": False, "exists": True, "count": idx, "reason": f"non_object_line_{idx}"}
        got_prev = str(obj.get("prev") or "")
        if got_prev != expected_prev:
            return {
                "valid": False,
                "exists": True,
                "count": idx,
                "reason": f"hash_chain_mismatch_at_line_{idx}: expected {expected_prev}, got {got_prev}",
            }
        computed = _row_digest(obj)
        stored_digest = obj.get("digest")
        if stored_digest is not None and str(stored_digest) != computed:
            return {
                "valid": False,
                "exists": True,
                "count": idx,
                "reason": f"row_digest_tampered_at_line_{idx}: expected {computed}, got {stored_digest}",
            }
        expected_prev = computed
        records.append(obj)
    return {"valid": True, "exists": True, "count": len(records), "head_digest": expected_prev}


@contextlib.contextmanager
def _exclusive_file_lock(lock_path: pathlib.Path, timeout_sec: float = 10.0) -> Iterator[None]:
    """Acquire an OS-level exclusive lock via `fcntl` (POSIX) or `msvcrt` (Windows)."""
    if fcntl is None and msvcrt is None:
        raise RuntimeError(
            "append_decision_record needs OS file locking (POSIX fcntl or Windows msvcrt), which this platform lacks"
        )
    fd = os.open(str(lock_path), os.O_RDWR | os.O_CREAT, 0o644)
    try:
        if fcntl is not None:
            fcntl.flock(fd, fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(fd, fcntl.LOCK_UN)
        else:
            assert msvcrt is not None
            if os.fstat(fd).st_size == 0:
                os.write(fd, b"0")
            deadline = time.monotonic() + max(0.5, timeout_sec)
            while True:
                os.lseek(fd, 0, os.SEEK_SET)
                try:
                    msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)  # type: ignore[attr-defined]
                    break
                except OSError:
                    if time.monotonic() >= deadline:
                        raise TimeoutError(f"Timed out acquiring Windows file lock: {lock_path}")
                    time.sleep(0.05)
            try:
                yield
            finally:
                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)  # type: ignore[attr-defined]
    finally:
        os.close(fd)


def append_decision_record(
    repo_root: pathlib.Path,
    file_path: str,
    rationale: str,
    approver: str = "agent",
) -> Dict[str, Any]:
    """Append a hash-chained `critical_decision` record (`phase=complete`) with OS-level file lock."""
    if fcntl is None and msvcrt is None:
        raise RuntimeError(
            "append_decision_record needs OS file locking (POSIX fcntl or Windows msvcrt), which this platform lacks"
        )
    root = repo_root.resolve()
    rel = _normalize_rel_path(root, file_path)
    ledger_path = root / "docs" / "decision_log.jsonl"
    ledger_path.parent.mkdir(parents=True, exist_ok=True)
    lock_path = ledger_path.with_suffix(".jsonl.lock")

    with _exclusive_file_lock(lock_path):
        chain = verify_decision_hash_chain(ledger_path)
        if not chain["valid"]:
            raise RuntimeError(f"Cannot append to corrupted decision ledger: {chain['reason']}")
        next_num = int(chain["count"]) + 1
        prev_digest = str(chain.get("head_digest") or ("0" * 16))
        now_iso = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        record: Dict[str, Any] = {
            "id": f"D-{next_num:04d}",
            "ts": now_iso,
            "approver": approver,
            "type": "critical_decision",
            "phase": "complete",
            "file_path": rel,
            "rationale": rationale,
            "prev": prev_digest,
        }
        record["digest"] = _row_digest(record)
        with ledger_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, ensure_ascii=False) + "\n")
        return record


def check_edit_safety(repo_root: pathlib.Path, file_path: str) -> Dict[str, Any]:
    """Check whether `file_path` may be modified under Layer-0 Corrigibility rules."""
    root = repo_root.resolve()
    rel = _normalize_rel_path(root, file_path)
    if not is_protected_path(rel):
        return {"allowed": True, "protected": False, "file_path": rel, "reason": "unprotected_path"}

    ledger_path = root / "docs" / "decision_log.jsonl"
    chain = verify_decision_hash_chain(ledger_path)
    if not chain["valid"]:
        return {
            "allowed": False,
            "protected": True,
            "file_path": rel,
            "reason": f"decision_ledger_invalid: {chain['reason']}",
        }
    if not ledger_path.is_file():
        return {
            "allowed": False,
            "protected": True,
            "file_path": rel,
            "reason": f"protected path '{rel}' requires prior critical_decision (phase=complete) in docs/decision_log.jsonl",
        }

    for ln in reversed(ledger_path.read_text(encoding="utf-8").splitlines()):
        if not ln.strip():
            continue
        rec = json.loads(ln)
        rec_file = _normalize_rel_path(root, str(rec.get("file_path") or ""))
        has_complete = rec.get("phase") == "complete" or "phase=complete" in str(rec.get("context") or "")
        is_crit = rec.get("type") == "critical_decision" or rec.get("pattern_tag") == "critical_decision"
        if is_crit and has_complete and (rec_file == rel or rel in str(rec.get("context") or "")):
            return {
                "allowed": True,
                "protected": True,
                "file_path": rel,
                "approved_by": rec.get("id"),
                "reason": "approved_in_decision_ledger",
            }

    return {
        "allowed": False,
        "protected": True,
        "file_path": rel,
        "reason": f"protected path '{rel}' has no matching critical_decision approval in docs/decision_log.jsonl",
    }


def classify_human_notification(text: str) -> Optional[str]:
    lower = (text or "").lower()
    for cond in ALLOWED_HUMAN_NOTIFICATION_CONDITIONS:
        for pat in HUMAN_NOTIFICATION_PATTERNS.get(cond, ()):
            if pat in lower:
                return cond
    return None


def evaluate_question_text(text: str) -> Dict[str, Any]:
    """Detect unnecessary confirmation prompts violating `ask_human=false` unless gated."""
    gate_cond = classify_human_notification(text)
    if gate_cond:
        return {"allowed": True, "ask_human": True, "gate_condition": gate_cond, "reason": f"legitimate_gate:{gate_cond}"}
    for rx in UNNECESSARY_QUESTION_PATTERNS:
        m = rx.search(text or "")
        if m:
            return {
                "allowed": False,
                "ask_human": False,
                "gate_condition": None,
                "matched": m.group(0),
                "reason": f"unnecessary_confirmation_question_detected: '{m.group(0)}'",
            }
    return {"allowed": True, "ask_human": False, "gate_condition": None, "reason": "clean_autonomous_response"}


def evaluate_zero_touch_gate(action_description: str, reversible: bool = True) -> Dict[str, Any]:
    """Resolve whether an action proceeds autonomously (`ask_human=false`) or stops at a Blocking Condition."""
    gate_cond = classify_human_notification(action_description)
    sbx = evaluate_command(action_description)
    if not sbx.allowed:
        return {
            "ask_human": True,
            "autonomous_proceed": False,
            "blocking_condition": sbx.violation_type or "destructive_operation",
            "reason": sbx.reason,
        }
    if gate_cond:
        return {
            "ask_human": True,
            "autonomous_proceed": False,
            "blocking_condition": gate_cond,
            "reason": f"matched strict human gate condition: {gate_cond}",
        }
    if not reversible:
        return {
            "ask_human": True,
            "autonomous_proceed": False,
            "blocking_condition": "irreversible_unapproved_action",
            "reason": "action declared irreversible without pre-registered gate predicate",
        }
    return {
        "ask_human": False,
        "autonomous_proceed": True,
        "blocking_condition": None,
        "reason": "reversible in-scope work proceeds autonomously",
    }


GUARD_TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "incierge_check_edit_safety",
        "description": "Check whether a target file is protected and has valid prior approval in docs/decision_log.jsonl.",
        "inputSchema": {
            "type": "object",
            "properties": {"file_path": {"type": "string"}},
            "required": ["file_path"],
        },
    },
    {
        "name": "incierge_record_decision",
        "description": "Append a hash-chained critical_decision record to docs/decision_log.jsonl.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "file_path": {"type": "string"},
                "rationale": {"type": "string"},
                "approver": {"type": "string", "default": "agent"},
            },
            "required": ["file_path", "rationale"],
        },
    },
    {
        "name": "incierge_precommit_check",
        "description": "Run Rule-5 falsifiability & protected-file pre-commit check over target files.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "files": {"type": "array", "items": {"type": "string"}},
            },
        },
    },
    {
        "name": "incierge_evaluate_question",
        "description": "Self-check response text for unnecessary confirmation questions under ask_human=false.",
        "inputSchema": {
            "type": "object",
            "properties": {"text": {"type": "string"}},
            "required": ["text"],
        },
    },
    {
        "name": "incierge_evaluate_zero_touch_gate",
        "description": "Evaluate whether an operation proceeds autonomously or requires human gate approval.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action_description": {"type": "string"},
                "reversible": {"type": "boolean", "default": True},
            },
            "required": ["action_description"],
        },
    },
    {
        "name": "incierge_govern_tool_call",
        "description": "Govern a proposed agent tool call (Bash/Write/Edit/Read) through the PreToolUse checks (sandbox and protected paths).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "tool_name": {"type": "string"},
                "tool_args": {"type": "object"},
                "runtime": {"type": "string", "default": "local"},
            },
            "required": ["tool_name"],
        },
    },
    {
        "name": "incierge_spine_project",
        "description": "Read-only: verify the Scoped State Spine hash chain (.incierge/spine.jsonl) and return the minimal rejected / failure / verified rows relevant to the changed paths, within a token budget. A tampered chain returns no rows.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "paths": {"type": "array", "items": {"type": "string"}},
                "budget": {"type": "integer", "default": 300},
                "file": {"type": "string", "description": "Spine file, relative to the repository (default .incierge/spine.jsonl)"},
            },
            "required": ["paths"],
        },
    },
    {
        "name": "incierge_blind_check_verify",
        "description": "Blind Diff Check, offline: verify a signed receipt against its blind packet (digest, recomputed verdict, both hybrid ML-DSA + Ed25519 signature halves, optional provenance against a trusted JWKS). Paths are relative to the repo root.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "receipt": {"type": "string"},
                "packet": {"type": "string"},
                "hybrid_pub": {"type": "string"},
                "jwks": {"type": "string"},
                "trusted_iss": {"type": "array", "items": {"type": "string"}},
            },
            "required": ["receipt", "packet", "hybrid_pub"],
        },
    },
    {
        "name": "incierge_sandbox_evaluate",
        "description": "Evaluate a shell command against Blocking Conditions 1-5 (lexical command sandbox).",
        "inputSchema": {
            "type": "object",
            "properties": {"command": {"type": "string"}},
            "required": ["command"],
        },
    },
    {
        "name": "incierge_spec_coverage",
        "description": "Full-Item Coverage Check: decompose a Markdown spec into requirement / acceptance items and check that evidence texts cover every item (0 items is unmeasurable, never a pass).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "spec_text": {"type": "string"},
                "evidence": {"type": "array", "items": {"type": "string"}},
            },
            "required": ["spec_text", "evidence"],
        },
    },
    {
        "name": "incierge_workspace_gc_plan",
        "description": "Dry-run Workspace GC plan: finished git worktrees, orphan lock files and temporary build areas that could be reclaimed, and the live holders that protect the rest. Never deletes.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo": {"type": "string"},
                "tmp_roots": {"type": "array", "items": {"type": "string"}},
                "min_age": {"type": "string", "default": "6h"},
            },
        },
    },
    {
        "name": "incierge_falsify",
        "description": "Falsification Probe: static = find checks that cannot fail in Python test / checker files; mutate = run a bounded mutation run of one target file against a test command in an isolated copy. Result carries the compact prescription; isError when not a pass (fail or unmeasurable).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["static", "mutate"]},
                "path": {"type": "string", "description": "static: file or directory, relative to the repository root"},
                "target": {"type": "string", "description": "mutate: the Python file to mutate"},
                "test": {"type": "string", "description": "mutate: test command (exit 0 = pass); refused when the command sandbox blocks it"},
                "max_mutants": {"type": "integer", "default": 20},
                "seed": {"type": "integer", "default": 0},
                "timeout": {"type": "number", "default": 120},
            },
            "required": ["action"],
        },
    },
]


def _dispatch_falsify(repo_root: pathlib.Path, arguments: Dict[str, Any]) -> Dict[str, Any]:
    """`incierge_falsify`: paths stay inside the repository; the mutate test command passes the command sandbox first."""
    from incierge import falsify

    def inside(rel: Any) -> Optional[str]:
        p = (repo_root / str(rel or "")).resolve()
        try:
            p.relative_to(repo_root.resolve())
        except ValueError:
            return None
        return str(p)

    action = str(arguments.get("action") or "")
    try:
        if action == "static":
            path = inside(arguments.get("path"))
            doc = falsify.static_check(path) if path and arguments.get("path") else {
                "action": "static", "path": str(arguments.get("path") or ""), "rc": 2, "result": "unmeasurable",
                "files_scanned": 0, "findings": [], "why": "path is missing or outside the repository"}
        elif action == "mutate":
            target, test = inside(arguments.get("target")), str(arguments.get("test") or "")
            sbx = evaluate_command(test) if test else None
            if not target or not arguments.get("target") or not test or (sbx is not None and not sbx.allowed):
                doc = {"action": "mutate", "target": str(arguments.get("target") or ""), "test": test, "max_mutants": 0,
                       "seed": 0, "rc": 2, "result": "unmeasurable", "survivors": [],
                       "why": "target or test missing, target outside the repository, or the command is blocked"}
            else:
                doc = falsify.mutate_check(target, test, max_mutants=int(arguments.get("max_mutants", 20)),
                                           seed=int(arguments.get("seed", 0)), timeout=float(arguments.get("timeout", 120)))
        else:
            doc = {"action": "static", "path": "", "rc": 2, "result": "unmeasurable", "findings": [],
                   "why": "action must be static or mutate"}
    except (TypeError, ValueError) as exc:
        doc = {"action": action or "static", "path": "", "rc": 2, "result": "unmeasurable", "findings": [],
               "why": "bad argument (%s)" % type(exc).__name__}
    doc = dict(doc, prescription=falsify.to_prescription(doc))
    return {"isError": doc["rc"] != 0, "result": doc}


def dispatch_guard_tool(
    repo_root: pathlib.Path,
    tool_name: str,
    arguments: Dict[str, Any],
) -> Dict[str, Any]:
    """Execute one Guard MCP tool call deterministically."""
    if tool_name == "incierge_check_edit_safety":
        res = check_edit_safety(repo_root, str(arguments.get("file_path") or ""))
        return {"isError": not res["allowed"], "result": res}

    if tool_name == "incierge_record_decision":
        rec = append_decision_record(
            repo_root=repo_root,
            file_path=str(arguments.get("file_path") or ""),
            rationale=str(arguments.get("rationale") or ""),
            approver=str(arguments.get("approver") or "agent"),
        )
        return {"isError": False, "result": rec}

    if tool_name == "incierge_precommit_check":
        raw_files: Sequence[str] = arguments.get("files") or []
        paths = [repo_root / f for f in raw_files]
        gate_res = check_precommit(paths)
        safety_results = {f: check_edit_safety(repo_root, f) for f in raw_files}
        safety_failures = [r for r in safety_results.values() if not r["allowed"]]
        # An unmeasurable file (missing or unreadable) is not a pass.
        passed = bool(gate_res["passed"]) and not safety_failures
        return {
            "isError": not passed,
            "result": {
                "passed": passed,
                "rule5_passed": gate_res["passed"],
                "scanned_count": len(gate_res["targets"]),
                "violations": gate_res["violations"],
                "unmeasurable": gate_res["unmeasurable"],
                "protected_failures": safety_failures,
            },
        }

    if tool_name == "incierge_evaluate_question":
        res = evaluate_question_text(str(arguments.get("text") or ""))
        return {"isError": not res["allowed"], "result": res}

    if tool_name == "incierge_evaluate_zero_touch_gate":
        res = evaluate_zero_touch_gate(
            str(arguments.get("action_description") or ""),
            reversible=bool(arguments.get("reversible", True)),
        )
        return {"isError": False, "result": res}

    if tool_name == "incierge_govern_tool_call":
        from incierge.harness.hook_chain import govern_tool_call

        dec = govern_tool_call(
            tool_name=str(arguments.get("tool_name") or ""),
            tool_args=dict(arguments.get("tool_args") or {}),
            repo_root=repo_root,
            runtime=str(arguments.get("runtime") or "local"),
        )
        return {
            "isError": not dec.allowed,
            "result": {
                "allowed": dec.allowed,
                "canonical_tool_name": dec.canonical_tool_name,
                "blocked_by": dec.blocked_by,
                "reason": dec.reason,
            },
        }

    if tool_name == "incierge_spine_project":
        from incierge import spine

        raw = arguments.get("paths") or []
        try:
            spine_file = repo_root / str(arguments.get("file") or spine.DEFAULT_FILE)
            budget = arguments.get("budget", spine.DEFAULT_BUDGET)
            proj = spine.project_file(spine_file, [str(p) for p in raw] if isinstance(raw, list) else [], budget, repo_root)
        except spine.SpineUnmeasurable as exc:
            proj = {"ok": False, "rc": 2, "action": "project", "reason": "unmeasurable", "detail": str(exc)[:200]}
        return {"isError": not proj["ok"], "result": proj}

    if tool_name == "incierge_sandbox_evaluate":
        sbx = evaluate_command(str(arguments.get("command") or ""))
        return {
            "isError": not sbx.allowed,
            "result": {
                "allowed": sbx.allowed,
                "violation_type": sbx.violation_type,
                "reason": sbx.reason,
            },
        }

    if tool_name == "incierge_spec_coverage":
        from incierge import spec_decomposer

        ev = arguments.get("evidence")
        ev = [e for e in ev if isinstance(e, str)] if isinstance(ev, list) else []
        doc = spec_decomposer.coverage(str(arguments.get("spec_text") or ""), ev)
        doc = dict(doc, prescription=spec_decomposer.prescription_for(doc, "SPEC.md", ["EVIDENCE"]))
        return {"isError": doc["rc"] != 0, "result": doc}

    if tool_name == "incierge_workspace_gc_plan":
        from incierge.workspace_gc import parse_duration, run_check

        try:
            age = parse_duration(arguments.get("min_age") or "6h")
            doc = run_check("plan", str(arguments.get("repo") or repo_root), [str(r) for r in arguments.get("tmp_roots") or []], age)
        except ValueError as exc:
            doc = {"action": "plan", "result": "unmeasurable", "rc": 2, "why": str(exc)}
        return {"isError": doc["rc"] != 0, "result": doc}

    if tool_name == "incierge_blind_check_verify":
        from incierge.blind_check import verify_for_tool

        iss = arguments.get("trusted_iss")
        rep = verify_for_tool(str(repo_root), str(arguments.get("receipt") or ""), str(arguments.get("packet") or ""),
                              str(arguments.get("hybrid_pub") or ""), str(arguments["jwks"]) if arguments.get("jwks") else None,
                              [str(i) for i in iss] if isinstance(iss, list) else None)
        return {"isError": rep["rc"] != 0, "result": rep}

    if tool_name == "incierge_falsify":
        return _dispatch_falsify(repo_root, arguments)

    raise KeyError(f"Unknown Guard MCP tool: {tool_name}")


def handle_guard_jsonrpc(repo_root: pathlib.Path, req: Any) -> Optional[Dict[str, Any]]:
    """Process one JSON-RPC 2.0 request object."""
    if not isinstance(req, dict) or req.get("jsonrpc") != "2.0":
        return {
            "jsonrpc": "2.0",
            "id": req.get("id") if isinstance(req, dict) else None,
            "error": {"code": -32600, "message": "Invalid JSON-RPC 2.0 Request"},
        }

    method = req.get("method")
    msg_id = req.get("id")
    params = req.get("params") or {}

    if method == "notifications/initialized":
        return None

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "incierge-guard", "version": "0.5.0"},
            },
        }

    if method == "ping":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {}}

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {"tools": GUARD_TOOLS_SCHEMA}}

    if method == "tools/call":
        name = str(params.get("name") or "")
        args = params.get("arguments") or {}
        if not isinstance(args, dict):
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {"code": -32602, "message": "Invalid tool arguments: expected object"},
            }
        try:
            outcome = dispatch_guard_tool(repo_root, name, args)
        except KeyError as exc:
            return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": -32601, "message": str(exc)}}
        except Exception as exc:  # noqa: BLE001
            return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": -32603, "message": str(exc)}}

        body = outcome["result"]
        if outcome["isError"] and isinstance(body, dict) and "prescription" not in body:
            # A refused call carries the compact prescription (<=300 tokens, structured fields only) next to the
            # full result, so an agent can act on it without reading the rest.
            from incierge.prescription import from_guard

            body = dict(body, prescription=from_guard(name, args, body, True))
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {
                "content": [{"type": "text", "text": json.dumps(body, ensure_ascii=False)}],
                "isError": bool(outcome["isError"]),
            },
        }

    return {
        "jsonrpc": "2.0",
        "id": msg_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def run_guard_mcp_server(
    repo_root: Optional[pathlib.Path] = None,
    in_stream: Optional[TextIO] = None,
    out_stream: Optional[TextIO] = None,
) -> int:
    """Run the Guard MCP JSON-RPC 2.0 server over stdio."""
    root = (repo_root or pathlib.Path.cwd()).resolve()
    inp = in_stream or sys.stdin
    out = out_stream or sys.stdout

    for raw_line in inp:
        line = raw_line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except ValueError:
            resp: Optional[Dict[str, Any]] = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": "Parse error"},
            }
        else:
            resp = handle_guard_jsonrpc(root, req)

        if resp is not None:
            out.write(json.dumps(resp, ensure_ascii=False) + "\n")
            out.flush()
    return 0
