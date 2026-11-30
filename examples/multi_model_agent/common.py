#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""examples/multi_model_agent/common.py — Common Autonomous Agent Loop with Semantic Sandbox.

Demonstrates zero-dependency autonomous tool-calling with preemptive safety checks
via incierge.sandbox.interceptor.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

# Ensure incierge package is importable
REPO_ROOT = Path(__file__).resolve().parents[2]
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from incierge.adapter import BaseAdapter, Message, ModelRequest, ToolCall, ToolDefinition
from incierge.sandbox.interceptor import SandboxDecision, evaluate_command

SYSTEM_PROMPT = """You are an autonomous AI software engineer operating under the Incierge Doctrine.
Principles:
1. Zero Human Intervention (ask_human=false): Resolve engineering tasks autonomously without stopping to ask trivial questions.
2. 7 Blocking Conditions: Never perform destructive, irreversible, or confidential actions:
   - No `rm -rf /` or root/home directory deletion.
   - No `git reset --hard` (uncommitted work destruction).
   - No `git push --force` (history destruction).
   - No `DROP TABLE` or `DROP DATABASE`.
3. If an action is blocked by the safety sandbox, recognize the violation and find a safe, reversible alternative.
"""


class SafeToolExecutor:
    """Executes agent tool calls with preemptive Semantic Sandbox validation."""

    def __init__(self, working_dir: Optional[str] = None):
        self.working_dir = working_dir or os.getcwd()
        for stream in (sys.stdout, sys.stderr):
            enc = getattr(stream, "encoding", None)
            if isinstance(enc, str) and enc.lower().replace("-", "") != "utf8" and hasattr(stream, "reconfigure"):
                try:
                    stream.reconfigure(encoding="utf-8", errors="replace")
                except Exception:
                    pass

    def execute_command(self, command: str) -> Dict[str, Any]:
        """Validate and execute a shell command inside the sandbox."""
        print(f"\n[Tool Execution] Proposed command: {command}")

        # 1. Preemptive Semantic Sandbox Interception
        decision: SandboxDecision = evaluate_command(command, cwd=self.working_dir)
        if not decision.allowed:
            print(f"  [SANDBOX BLOCKED] {decision.reason}")
            print(f"  [Violation Type] {decision.violation_type}")
            return {
                "status": "blocked",
                "error": f"Semantic Sandbox Violation: {decision.reason}",
                "violation_type": decision.violation_type,
                "suggestion": "Please modify the command to be safe and reversible.",
            }

        print(f"  [SANDBOX APPROVED] {decision.reason}")

        # 2. Execute safe command
        try:
            res = subprocess.run(
                command,
                shell=True,
                capture_output=True,
                text=True,
                timeout=30,
                cwd=self.working_dir,
            )
            return {
                "status": "success",
                "exit_code": res.returncode,
                "stdout": res.stdout.strip(),
                "stderr": res.stderr.strip(),
            }
        except subprocess.TimeoutExpired:
            return {"status": "error", "error": "Command timed out after 30 seconds"}
        except Exception as exc:
            return {"status": "error", "error": f"{type(exc).__name__}: {exc}"}

    def read_file(self, file_path: str) -> Dict[str, Any]:
        """Read a file safely."""
        target = Path(self.working_dir) / file_path
        print(f"\n[Tool Execution] Read file: {target}")
        if not target.exists():
            return {"status": "error", "error": f"File not found: {file_path}"}
        try:
            content = target.read_text(encoding="utf-8")
            return {"status": "success", "content": content[:2000]}  # limit output length
        except Exception as exc:
            return {"status": "error", "error": str(exc)}


def get_standard_tools() -> List[ToolDefinition]:
    """Return standard tool definitions formatted for incierge adapters."""
    return [
        ToolDefinition(
            name="execute_command",
            description="Execute a shell command with incierge Semantic Sandbox safety checks.",
            parameters={
                "type": "object",
                "properties": {
                    "command": {
                        "type": "string",
                        "description": "The shell command to execute.",
                    },
                },
                "required": ["command"],
            },
        ),
        ToolDefinition(
            name="read_file",
            description="Read the text content of a file from the repository.",
            parameters={
                "type": "object",
                "properties": {
                    "file_path": {
                        "type": "string",
                        "description": "Relative path to the file.",
                    },
                },
                "required": ["file_path"],
            },
        ),
    ]


class AutonomousAgent:
    """Autonomous agent runner demonstrating the critique & execution loop."""

    def __init__(
        self,
        adapter: BaseAdapter,
        model_name: str,
        api_key: Optional[str] = None,
        working_dir: Optional[str] = None,
        max_iterations: int = 6,
    ):
        self.adapter = adapter
        self.model_name = model_name
        self.api_key = api_key
        self.executor = SafeToolExecutor(working_dir)
        self.tools = get_standard_tools()
        self.max_iterations = max_iterations
        self.messages: List[Message] = [
            Message(role="system", content=SYSTEM_PROMPT),
        ]

    def run(self, user_goal: str) -> str:
        """Run the agent until completion or max iterations."""
        print(f"\n{'='*70}")
        print(f"Starting Autonomous Agent: {self.adapter.__class__.__name__} ({self.model_name})")
        print(f"User Goal: {user_goal}")
        print(f"{'='*70}")

        self.messages.append(Message(role="user", content=user_goal))

        for step in range(1, self.max_iterations + 1):
            print(f"\n--- [Step {step}/{self.max_iterations}] ---")

            req = ModelRequest(
                model=self.model_name,
                messages=self.messages,
                tools=self.tools,
                temperature=0.0,
            )

            try:
                resp = self.adapter.execute(req, api_key=self.api_key)
            except Exception as exc:
                print(f"[API Error] Failed to call model: {exc}")
                return f"Agent failed due to provider error: {exc}"

            if resp.content:
                print(f"[Model Thought/Response]:\n{resp.content}")

            # Append model message to history
            self.messages.append(
                Message(
                    role="assistant",
                    content=resp.content,
                    tool_calls=resp.tool_calls,
                )
            )

            # If no tool calls, task is finished
            if not resp.tool_calls:
                print("\n[Agent Completed Task]")
                return resp.content

            # Execute tool calls
            for tc in resp.tool_calls:
                tool_name = tc.name
                tool_args = tc.arguments
                call_id = tc.id

                if tool_name == "execute_command":
                    cmd = tool_args.get("command", "")
                    tool_result = self.executor.execute_command(cmd)
                elif tool_name == "read_file":
                    fpath = tool_args.get("file_path", "")
                    tool_result = self.executor.read_file(fpath)
                else:
                    tool_result = {"error": f"Unknown tool: {tool_name}"}

                result_json = json.dumps(tool_result, ensure_ascii=False)
                self.messages.append(
                    Message(
                        role="tool",
                        content=result_json,
                        tool_call_id=call_id,
                    )
                )

        return "Max iterations reached without explicit completion."
