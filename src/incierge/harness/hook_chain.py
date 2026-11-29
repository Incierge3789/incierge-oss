#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""incierge.harness.hook_chain — Universal Runtime Hook Chain Dispatcher.

Executes canonical Claude-compatible hook chains across all agent runtimes
(`claude`, `codex`, `cursor`, `agy`, `local`, `muse`, `gemma`, `openclaw`, `hermes`)
without duplicating policy logic:
- Strips virtualenv paths (`strip_venv_env`) so hooks never break under `.venv` / `uv`.
- Maps tool names and arguments from any runner to canonical hook payload keys.
- Enforces **fail-closed `PreToolUse`**: exit 2, JSON block/deny, non-zero exit, or
  timeout all block execution; non-PreToolUse telemetry hooks record errors without halting.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

ALLOWED_RUNTIMES: tuple[str, ...] = (
    "claude",
    "codex",
    "cursor",
    "agy",
    "local",
    "muse",
    "gemma",
    "openclaw",
    "hermes",
)
EVENTS: tuple[str, ...] = (
    "SessionStart",
    "UserPromptSubmit",
    "PreToolUse",
    "PostToolUse",
    "Stop",
)
FAIL_CLOSED_EVENTS: tuple[str, ...] = ("PreToolUse",)


class ChainUnavailable(RuntimeError):
    """Hook settings file is missing or unreadable (undecidable, never treated as 0 blocks)."""


@dataclass
class HookDecision:
    allowed: bool
    event: str
    runtime: str
    canonical_tool_name: str
    unmapped: bool = False
    executed_hooks: int = 0
    blocked_by: Optional[str] = None
    reason: str = "allow"
    warnings: List[str] = field(default_factory=list)


def strip_venv_env(env: Dict[str, str]) -> Dict[str, str]:
    """Remove virtualenv Python shims & cross-repo GIT_* overrides from hook environment."""
    cleaned = dict(env)
    venv = cleaned.pop("VIRTUAL_ENV", "")
    vbins = {os.path.join(venv, "bin")} if venv else set()
    for p in cleaned.get("PATH", "").split(os.pathsep):
        if p and os.path.isfile(os.path.join(os.path.dirname(p.rstrip("/")), "pyvenv.cfg")):
            vbins.add(p)
    if vbins:
        cleaned["PATH"] = os.pathsep.join(
            p for p in cleaned.get("PATH", "").split(os.pathsep) if p and p not in vbins
        )
    cleaned.pop("PYTHONHOME", None)
    cleaned.pop("__PYVENV_LAUNCHER__", None)
    for k in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY"):
        cleaned.pop(k, None)
    return cleaned


def map_runtime_tool_input(tool_name: str, raw_args: Dict[str, Any]) -> Tuple[str, Dict[str, Any], bool]:
    """Normalize heterogeneous agent tool names (`run_command`, `exec_command`, `write_file`, etc.)
    into canonical hook payload shapes (`Bash`, `Write`, `Edit`, `Read`).
    Returns `(canonical_name, normalized_input, unmapped)`.
    """
    low = (tool_name or "").strip().lower()
    args = dict(raw_args or {})

    if low in ("bash", "run_command", "exec_command", "shell", "terminal", "execute_command"):
        cmd = str(
            args.get("command")
            or args.get("CommandLine")
            or args.get("cmd")
            or args.get("script")
            or ""
        )
        return "Bash", {"command": cmd}, False

    if low in ("write", "write_file", "create_file"):
        fp = str(args.get("file_path") or args.get("Path") or args.get("path") or "")
        content = args.get("content") if args.get("content") is not None else args.get("Content", "")
        return "Write", {"file_path": fp, "content": str(content)}, False

    if low in ("edit", "edit_file", "replace_in_file", "patch_file"):
        fp = str(args.get("file_path") or args.get("Path") or args.get("path") or "")
        old_s = str(args.get("old_string") or args.get("Target") or "")
        new_s = str(args.get("new_string") or args.get("Replacement") or "")
        return "Edit", {"file_path": fp, "old_string": old_s, "new_string": new_s}, False

    if low in ("read", "read_file", "view_file"):
        fp = str(args.get("file_path") or args.get("Path") or args.get("path") or "")
        return "Read", {"file_path": fp}, False

    return tool_name, args, True


def _parse_hook_output_block(stdout_text: str) -> Optional[str]:
    text = (stdout_text or "").strip()
    if not text:
        return None
    for line in reversed(text.splitlines()):
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            obj = json.loads(line)
        except ValueError:
            continue
        if not isinstance(obj, dict):
            continue
        if obj.get("decision") == "block" or obj.get("continue") is False:
            return str(obj.get("reason") or obj.get("stopReason") or "blocked_by_hook_json")
        hso = obj.get("hookSpecificOutput")
        if isinstance(hso, dict) and hso.get("permissionDecision") == "deny":
            return str(hso.get("permissionDecisionReason") or "permission_denied_by_hook")
    return None


def load_hook_settings(settings_path: Path) -> Dict[str, Any]:
    if not settings_path.is_file():
        raise ChainUnavailable(f"Hook settings file not found: {settings_path}")
    try:
        data = json.loads(settings_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ChainUnavailable(f"Hook settings unreadable: {settings_path} ({exc})") from exc
    if not isinstance(data, dict):
        raise ChainUnavailable(f"Hook settings root must be JSON object: {settings_path}")
    return data


def run_hook_event(
    event: str,
    settings_path: Path,
    tool_name: str = "",
    tool_args: Optional[Dict[str, Any]] = None,
    runtime: str = "local",
    cwd: Optional[Path] = None,
    timeout_sec: float = 15.0,
    extra_pythonpath: Optional[str] = None,
) -> HookDecision:
    """Execute all matching hooks for `event` from `settings_path`."""
    if event not in EVENTS:
        raise ValueError(f"Unsupported hook event: {event}")
    rt = runtime.strip().lower()
    if rt not in ALLOWED_RUNTIMES:
        raise ValueError(f"Unsupported runtime '{runtime}'. Allowed: {ALLOWED_RUNTIMES}")

    settings = load_hook_settings(settings_path)
    hooks_root = settings.get("hooks") or {}
    entries = hooks_root.get(event) or []

    canon_tool, mapped_input, unmapped = (
        map_runtime_tool_input(tool_name, tool_args or {}) if tool_name else ("", {}, False)
    )

    payload = {
        "hook_event_name": event,
        "runtime": rt,
        "tool_name": canon_tool,
        "raw_tool_name": tool_name,
        "tool_input": mapped_input,
        "cwd": str((cwd or Path.cwd()).resolve()),
    }
    stdin_bytes = json.dumps(payload, ensure_ascii=False)

    base_env = strip_venv_env(dict(os.environ))
    base_env["INCIERGE_RUNTIME"] = rt
    base_env["CLAUDE_AGENT_TYPE"] = rt
    if extra_pythonpath:
        base_env["PYTHONPATH"] = extra_pythonpath

    executed = 0
    warnings: List[str] = []
    fail_closed = event in FAIL_CLOSED_EVENTS

    for group in entries:
        if not isinstance(group, dict):
            continue
        matcher = str(group.get("matcher") or "")
        if matcher and canon_tool:
            try:
                if not re.fullmatch(matcher, canon_tool):
                    continue
            except re.error as exc:
                if fail_closed:
                    return HookDecision(
                        False, event, rt, canon_tool, unmapped, executed, matcher, f"invalid_matcher_regex: {exc}"
                    )
                warnings.append(f"invalid_matcher:{matcher}:{exc}")
                continue

        for h in group.get("hooks") or []:
            if not isinstance(h, dict) or h.get("type", "command") != "command":
                continue
            cmd = str(h.get("command") or "").strip()
            if not cmd:
                continue
            executed += 1
            try:
                proc = subprocess.run(
                    cmd,
                    shell=True,
                    input=stdin_bytes,
                    text=True,
                    capture_output=True,
                    cwd=str((cwd or Path.cwd()).resolve()),
                    env=base_env,
                    timeout=float(h.get("timeout") or timeout_sec),
                )
            except subprocess.TimeoutExpired:
                if fail_closed:
                    return HookDecision(
                        False, event, rt, canon_tool, unmapped, executed, cmd, "hook_timeout_fail_closed"
                    )
                warnings.append(f"timeout:{cmd}")
                continue
            except OSError as exc:
                if fail_closed:
                    return HookDecision(
                        False, event, rt, canon_tool, unmapped, executed, cmd, f"hook_exec_error:{exc}"
                    )
                warnings.append(f"oserror:{cmd}:{exc}")
                continue

            json_block = _parse_hook_output_block(proc.stdout)
            if proc.returncode == 2 or json_block:
                reason = json_block or proc.stderr.strip() or "blocked_by_hook_exit_2"
                return HookDecision(False, event, rt, canon_tool, unmapped, executed, cmd, reason, warnings)

            if proc.returncode != 0:
                if fail_closed:
                    reason = proc.stderr.strip() or f"hook_failed_rc_{proc.returncode}_fail_closed"
                    return HookDecision(False, event, rt, canon_tool, unmapped, executed, cmd, reason, warnings)
                warnings.append(f"rc={proc.returncode}:{cmd}")

    return HookDecision(True, event, rt, canon_tool, unmapped, executed, None, "allow", warnings)


def govern_tool_call(
    tool_name: str,
    tool_args: Dict[str, Any],
    repo_root: Path,
    runtime: str = "local",
    settings_path: Optional[Path] = None,
) -> HookDecision:
    """Single-call PreToolUse governance entry for MCP & local agent loops."""
    if settings_path and settings_path.is_file():
        return run_hook_event(
            "PreToolUse",
            settings_path=settings_path,
            tool_name=tool_name,
            tool_args=tool_args,
            runtime=runtime,
            cwd=repo_root,
        )
    # Built-in portable semantic & protected-path fallback when no external settings.json exists yet
    from incierge.guard.mcp_server import check_edit_safety
    from incierge.sandbox.interceptor import evaluate_command

    canon_tool, mapped, unmapped = map_runtime_tool_input(tool_name, tool_args)
    if canon_tool == "Bash":
        res = evaluate_command(mapped.get("command", ""))
        if not res.allowed:
            return HookDecision(
                False,
                "PreToolUse",
                runtime,
                canon_tool,
                unmapped,
                1,
                "builtin_semantic_sandbox",
                res.reason,
            )
    elif canon_tool in ("Write", "Edit"):
        safety = check_edit_safety(repo_root, mapped.get("file_path", ""))
        if not safety["allowed"]:
            return HookDecision(
                False,
                "PreToolUse",
                runtime,
                canon_tool,
                unmapped,
                1,
                "builtin_corrigibility_gate",
                safety["reason"],
            )
    return HookDecision(True, "PreToolUse", runtime, canon_tool, unmapped, 1, None, "allow")
