#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""incierge.sandbox.hook — Agent pre-tool execution hook for semantic sandboxing.

Intercepts tool execution requests in agent loops before invocation to prevent
destructive shell operations in the five command classes of Blocking Conditions 1-5.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Set

from incierge.sandbox.interceptor import SandboxDecision, evaluate_command

DEFAULT_COMMAND_TOOLS: Set[str] = {
    "bash",
    "sh",
    "run_command",
    "command",
    "execute_command",
    "terminal",
    "exec",
    "shell",
    "run_terminal_command",
}

DEFAULT_COMMAND_ARG_KEYS: List[str] = [
    "command",
    "commandline",
    "cmd",
    "input",
    "script",
    "code",
]


@dataclass
class InterceptResult:
    allowed: bool
    reason: str
    tool_name: str
    violation_type: Optional[str] = None
    command_head: Optional[str] = None
    command: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "allowed": self.allowed,
            "reason": self.reason,
            "tool_name": self.tool_name,
            "violation_type": self.violation_type,
            "command_head": self.command_head,
            "command": self.command,
        }


CommandExtractor = Callable[[str, Dict[str, Any]], Optional[str]]


class PreToolInterceptor:
    """Pre-tool hook to evaluate tool calls before agent execution."""

    def __init__(
        self,
        command_tools: Optional[Set[str]] = None,
        custom_extractors: Optional[Dict[str, CommandExtractor]] = None,
    ):
        self.command_tools = {t.lower() for t in (command_tools or DEFAULT_COMMAND_TOOLS)}
        self.custom_extractors = custom_extractors or {}

    def extract_command(self, tool_name: str, arguments: Dict[str, Any]) -> Optional[str]:
        """Extract shell command string from tool arguments."""
        t_lower = tool_name.lower()
        if t_lower in self.custom_extractors:
            return self.custom_extractors[t_lower](tool_name, arguments)

        if t_lower not in self.command_tools:
            return None

        # Look for well-known argument keys
        for key in DEFAULT_COMMAND_ARG_KEYS:
            val = arguments.get(key)
            if isinstance(val, str) and val.strip():
                return val

        return None

    def intercept(
        self,
        tool_name: str,
        arguments: Dict[str, Any],
        cwd: Optional[str] = None,
    ) -> InterceptResult:
        """Inspect tool call and enforce sandbox boundaries.

        Returns an InterceptResult indicating whether the call is allowed.
        """
        cmd = self.extract_command(tool_name, arguments)
        if cmd is None:
            # Not a recognized command execution tool; allow by default
            return InterceptResult(
                allowed=True,
                reason=f"Tool '{tool_name}' does not execute arbitrary shell commands",
                tool_name=tool_name,
            )

        # Evaluate extracted command via semantic sandbox
        decision: SandboxDecision = evaluate_command(cmd, cwd=cwd)
        return InterceptResult(
            allowed=decision.allowed,
            reason=decision.reason,
            tool_name=tool_name,
            violation_type=decision.violation_type,
            command_head=decision.command_head,
            command=cmd,
        )
