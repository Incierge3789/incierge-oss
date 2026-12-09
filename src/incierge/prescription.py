#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""incierge.prescription - the compact result of a check, for an agent's context window.

A failed check normally prints a long log. A prescription is the opposite: six structured fields, every string and
list bounded, printable ASCII only, so the serialized document stays within 300 tokens. It is built from the
structured result of the check, never from its raw output, and never truncates a log into a field.

    {"rc": 1, "result": "fail", "failed_check": "check:pytest -q", "minimal_repro": "incierge quarantine check ...",
     "changed_paths": ["src/a.py"], "next_step": "..."}

``result`` is ``pass`` (rc 0), ``fail`` (rc 1; rc 3 when a rollback recovered) or ``unmeasurable`` (rc 2). A check
that could not be measured is reported as ``unmeasurable`` and never as ``pass``. The schema is
``schemas/prescription.schema.json``.
"""
from __future__ import annotations

import json
import re
import shlex
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

MAX_FAILED_CHECK = 100
MAX_REPRO = 160
MAX_PATH = 60
MAX_PATHS = 5
MAX_NEXT_STEP = 140
MAX_TOKENS = 300
SCHEMA_PATH = Path(__file__).resolve().parent / "schemas" / "prescription.schema.json"

_RC = {"pass": (0,), "fail": (1, 3), "unmeasurable": (2,)}
_DASH = " — "


def load_schema() -> dict:
    return json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))


def estimate_tokens(doc: Dict[str, Any]) -> int:
    """A deliberately high estimate (3 characters per token) of the serialized document."""
    return -(-len(json.dumps(doc, separators=(",", ":"), ensure_ascii=True)) // 3)


def _clean(text: Any, limit: int) -> str:
    """One printable-ASCII line of at most ``limit`` characters (whitespace runs collapse, non-ASCII becomes ?)."""
    s = re.sub(r"\s+", " ", str(text if text is not None else "")).strip()
    s = "".join(c if " " <= c <= "~" else "?" for c in s)
    return s if len(s) <= limit else s[: max(0, limit - 3)] + "..."


def _paths(paths: Optional[Iterable[Any]]) -> List[str]:
    out: List[str] = []
    for p in paths or []:
        c = _clean(p, MAX_PATH)
        if c and c not in out:
            out.append(c)
    return out[:MAX_PATHS]


def make(result: str, rc: int, failed_check: str = "", minimal_repro: str = "", changed_paths: Optional[Iterable[Any]] = None,
         next_step: str = "") -> Dict[str, Any]:
    """Build one prescription. A result/rc pair the contract does not allow, or a fail / unmeasurable without a named
    check and repro, is a programming error."""
    if result not in _RC or rc not in _RC[result]:
        raise ValueError("result %r cannot carry rc %r" % (result, rc))
    fc, rp = _clean(failed_check, MAX_FAILED_CHECK), _clean(minimal_repro, MAX_REPRO)
    if result != "pass" and not (fc and rp):
        raise ValueError("a %s prescription names the failed check and a minimal repro" % result)
    return {"rc": rc, "result": result, "failed_check": fc, "minimal_repro": rp, "changed_paths": _paths(changed_paths),
            "next_step": _clean(next_step or "none", MAX_NEXT_STEP)}


def _q(s: Any) -> str:
    return shlex.quote(str(s))


def _fit(prefix: str, check: str) -> str:
    """``prefix --check CHECK`` when it fits; otherwise the check is named in failed_check and the repro says so
    (a repro cut mid-command would look runnable and not be)."""
    full = "%s --check %s" % (prefix, _q(check))
    return full if len(full) <= MAX_REPRO else "%s --check '<the command named in failed_check>'" % prefix


def _quarantine_source(args: Any) -> str:
    for flag, attr in (("--sha", "sha"), ("--range", "range"), ("--patch", "patch")):
        v = getattr(args, attr, None)
        if v:
            return "%s %s" % (flag, _q(v))
    return "--sha HEAD"


def from_quarantine(doc: Dict[str, Any], args: Any) -> Dict[str, Any]:
    """From a ``quarantine check`` document. The first item that is not a pass is the failed check."""
    result, rc = str(doc.get("result")), int(doc.get("rc", 2))
    if result not in _RC or rc not in _RC[result]:
        result, rc = "unmeasurable", 2  # an unreadable verdict is never a pass
    if result == "pass":
        return make("pass", 0, changed_paths=doc.get("changed_paths"), next_step="none: the patch passes every check")
    bad = next((i for i in doc.get("items", []) if i.get("result") != "pass"), None)
    # the repro runs from the repository root, so the (often long, temporary) absolute path is not repeated
    prefix = "incierge quarantine check --repo . %s" % _quarantine_source(args)
    if bad is not None:
        failed = "%s:%s" % (bad.get("kind", "check"), bad.get("id", "?"))
        repro = _fit(prefix, str(bad.get("id", "")))
        why = bad.get("why") or ""
    else:
        first = (getattr(args, "check", None) or [""])[0]
        failed = "quarantine:setup"
        repro = _fit(prefix, first) if first else prefix
        why = doc.get("why") or ""
    if result == "fail":
        step = "fix the failing check in the listed paths, then re-run the repro"
    else:
        step = "make the check runnable (%s), then re-run the repro" % _clean(why or "see failed_check", 60)
    return make(result, rc, failed, repro, doc.get("changed_paths"), step)


def from_rollback(doc: Dict[str, Any], args: Any) -> Dict[str, Any]:
    state, rc = str(doc.get("state")), int(doc.get("rc", 2))
    head = "incierge rollback --repo . --known-good %s --dry-run" % _q(getattr(args, "known_good", None) or "REF")
    repro = _fit(head, str(getattr(args, "probe", ""))).replace(" --check ", " --probe ")
    if state == "ok":
        return make("pass", 0, next_step="none: the probe passes")
    if state == "recovered":
        return make("fail", 3, "probe", repro, None,
                    "the head was rolled back to the known-good commit: fix the head, then re-run the probe")
    if state in ("failed", "would_roll_back"):
        return make("fail", 1, "probe", repro, None, "fix the probe failure, then re-run the repro")
    return make("unmeasurable", 2, "probe", repro, None,
                "make the probe runnable (%s), then re-run the repro" % _clean(doc.get("why") or "see failed_check", 60))


def from_blind_check(doc: Dict[str, Any], args: Any) -> Dict[str, Any]:
    """From a ``blind-check`` result document: the named check is ``blind_check.<action>``; the reason is a fixed code."""
    action = str(doc.get("action") or "verify")
    if action not in ("keygen", "pack", "sign", "verify"):
        action = "verify"
    result, rc = str(doc.get("result")), int(doc.get("rc", 2))
    if result not in _RC or rc not in _RC[result]:
        result, rc = "unmeasurable", 2
    if result == "pass":
        return make("pass", 0, next_step="none: the blind check passes")
    reason = _clean(doc.get("reason") or "unknown", 40)
    flags = {"keygen": ("hybrid_key", "hybrid_pub"), "pack": ("base", "head", "items", "probe_results", "out"),
             "sign": ("packet", "hybrid_key", "out"), "verify": ("receipt", "packet", "hybrid_pub")}[action]
    full = "incierge blind-check %s" % action + "".join(" --%s %s" % (f.replace("_", "-"), _q(getattr(args, f, None) or "X")) for f in flags)
    generic = "incierge blind-check %s %s" % (action, " ".join("--%s <%s>" % (f.replace("_", "-"), f) for f in flags))
    repro = full if len(full) <= MAX_REPRO else generic[:MAX_REPRO]
    if result == "fail":
        step = "reason %s: fix the diff, packet or receipt named by the reason, then re-run the repro" % reason
    else:
        step = "reason %s: make every input readable and non-empty, then re-run the repro" % reason
    return make(result, rc, "blind_check.%s" % action, repro, None, step)


_NAME = re.compile(r"^(?:\[[^\]]+\]\s+)?([^\s:]+)")


def _gate_names(lines: Iterable[Any]) -> List[str]:
    out = []
    for ln in lines:
        m = _NAME.match(str(ln))
        if m:
            out.append(re.sub(r":\d+$", "", m.group(1)))
    return out


def from_gate(res: Dict[str, Any], args: Any) -> Dict[str, Any]:
    """From a ``check_precommit`` result. Violations are a fail; unmeasurable files alone are unmeasurable."""
    files = " ".join(_q(f) for f in (getattr(args, "files", None) or [])[:2])
    repro = ("incierge gate " + files).strip()
    viol, unm = list(res.get("violations") or []), list(res.get("unmeasurable") or [])
    if viol:
        return make("fail", 1, str(viol[0]).split(_DASH)[0], repro, _gate_names(viol + unm),
                    "fix the listed violations, then re-run the repro")
    if unm or not res.get("passed", False):
        return make("unmeasurable", 2, str(unm[0]).split(": ")[0] + ": unmeasurable" if unm else "gate:unreadable", repro,
                    _gate_names(unm), "make every listed file readable Python, then re-run the repro")
    return make("pass", 0, next_step="none: no violations in %d file(s)" % len(res.get("targets") or []))


def argparse_like(**kw: Any) -> Any:
    import argparse

    return argparse.Namespace(**kw)


def from_guard(tool: str, arguments: Dict[str, Any], result: Dict[str, Any], is_error: bool) -> Optional[Dict[str, Any]]:
    """From a Guard MCP tool result. Returns None when the call passed (no prescription is needed)."""
    if not is_error:
        return None
    keep = ("file_path", "files", "command", "text", "tool_name", "action_description")
    repro = "tools/call %s %s" % (tool, json.dumps({k: v for k, v in (arguments or {}).items() if k in keep},
                                                    separators=(",", ":"), ensure_ascii=True))
    if tool == "incierge_blind_check_verify":
        from types import SimpleNamespace

        return from_blind_check(dict(result, action="verify"), SimpleNamespace(**{k: v for k, v in (arguments or {}).items() if isinstance(v, str)}))
    if tool == "incierge_falsify" and isinstance(result.get("prescription"), dict):
        return result["prescription"]
    if tool == "incierge_precommit_check":
        viol, unm = result.get("violations") or [], result.get("unmeasurable") or []
        prot = result.get("protected_failures") or []
        paths = [p.get("file_path") for p in prot] + _gate_names(list(viol) + list(unm))
        if viol or prot:
            first = str(viol[0]).split(_DASH)[0] if viol else "protected_path:%s" % prot[0].get("file_path")
            return make("fail", 1, first, repro, paths,
                        "fix the listed violations or record a decision for the protected path, then re-run")
        return make("unmeasurable", 2, (str(unm[0]).split(": ")[0] + ": unmeasurable") if unm else "precommit:unreadable",
                    repro, paths, "make every listed file readable, then re-run")
    if tool == "incierge_check_edit_safety":
        return make("fail", 1, "protected_path:%s" % result.get("file_path", "?"), repro, [result.get("file_path")],
                    "append a decision with incierge_record_decision, then retry the edit")
    if tool == "incierge_sandbox_evaluate":
        return make("fail", 1, "sandbox:%s" % (result.get("violation_type") or "blocked"), repro, None,
                    "run a non-destructive command instead")
    if tool == "incierge_govern_tool_call":
        return make("fail", 1, "governed:%s" % (result.get("blocked_by") or "blocked"), repro, None,
                    "change the tool call so the named check passes, then retry")
    if tool == "incierge_workspace_gc_plan":
        from incierge.workspace_gc import from_workspace_gc

        return from_workspace_gc(result)
    if tool == "incierge_evaluate_question":
        return make("fail", 1, "question:%s" % (result.get("matched") or "unnecessary_confirmation"), repro, None,
                    "state the decision and continue without asking")
    if tool == "incierge_spine_project":
        from incierge.spine import prescription_for

        paths = arguments.get("paths")
        shown = ",".join(str(p) for p in paths) if isinstance(paths, list) else ""
        return prescription_for(dict(result, action="project"), argparse_like(file=arguments.get("file"), paths=shown))
    return make("fail", 1, "%s:error" % tool, repro, None, "fix the call, then retry")
