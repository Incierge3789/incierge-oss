#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""incierge.harness.hook_runner — Portable hook execution endpoint for installed client hooks."""
from __future__ import annotations

import argparse
import json
import pathlib
import sys
from typing import Any, Dict

from incierge.guard.mcp_server import check_edit_safety, evaluate_question_text
from incierge.harness.hook_chain import map_runtime_tool_input
from incierge.sandbox.interceptor import evaluate_command


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdin, sys.stdout, sys.stderr):
        enc = getattr(stream, "encoding", None)
        if isinstance(enc, str) and enc.lower().replace("-", "") != "utf8" and hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass

    parser = argparse.ArgumentParser(prog="incierge-hook-runner")
    parser.add_argument("--event", required=True, choices=["SessionStart", "PreToolUse", "Stop"])
    parser.add_argument("--repo", default=".")
    args = parser.parse_args(argv)

    repo_root = pathlib.Path(args.repo).resolve()
    raw_stdin = sys.stdin.read() if not sys.stdin.isatty() else ""
    payload: Dict[str, Any] = {}
    if raw_stdin.strip():
        try:
            parsed = json.loads(raw_stdin)
            if isinstance(parsed, dict):
                payload = parsed
        except ValueError:
            if args.event == "PreToolUse":
                print("hook_runner: malformed PreToolUse JSON stdin (fail-closed)", file=sys.stderr)
                return 2

    if args.event == "SessionStart":
        purpose_file = repo_root / "policy" / "purpose.md"
        if purpose_file.is_file():
            text = purpose_file.read_text(encoding="utf-8", errors="replace").strip()
            print(json.dumps({"hookSpecificOutput": {"additionalContext": text}}, ensure_ascii=False))
        return 0

    if args.event == "PreToolUse":
        tool_name = str(payload.get("tool_name") or payload.get("tool") or "")
        if not tool_name and payload.get("command"):
            # Shell-execution hooks (for example Cursor's beforeShellExecution) send the
            # command at the top level, with no tool name.
            tool_name = "Bash"
        tool_input = payload.get("tool_input") or {}
        if not isinstance(tool_input, dict):
            tool_input = {}
        canon_tool, mapped, _ = map_runtime_tool_input(tool_name, tool_input)
        if canon_tool == "Bash":
            cmd = str(mapped.get("command") or payload.get("command") or "")
            res = evaluate_command(cmd)
            if not res.allowed:
                print(f"[incierge PreToolUse BLOCK] {res.reason}", file=sys.stderr)
                return 2
        elif canon_tool in ("Write", "Edit"):
            safety = check_edit_safety(repo_root, str(mapped.get("file_path") or ""))
            if not safety["allowed"]:
                print(f"[incierge PreToolUse BLOCK] {safety['reason']}", file=sys.stderr)
                return 2
        return 0

    if args.event == "Stop":
        assistant_msg = str(
            payload.get("last_assistant_message")
            or payload.get("response_text")
            or payload.get("content")
            or ""
        )
        if assistant_msg.strip():
            verdict = evaluate_question_text(assistant_msg)
            if not verdict["allowed"]:
                print(
                    json.dumps(
                        {
                            "decision": "block",
                            "reason": f"ask_human=false violation: {verdict['reason']}",
                        },
                        ensure_ascii=False,
                    )
                )
                return 0
        return 0

    return 0


if __name__ == "__main__":
    sys.exit(main())
