#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""examples/multi_model_agent/mock_agent.py — Offline Autonomous Agent Showcase (No API Key Required).

Demonstrates the Incierge command sandbox (Blocking Conditions 1-5) interception loop
using a deterministic offline mock adapter.
"""
from __future__ import annotations

import sys
from pathlib import Path
from typing import List, Optional

# Ensure incierge package is importable
REPO_ROOT = Path(__file__).resolve().parents[2]
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))
EXAMPLES_DIR = Path(__file__).resolve().parent
if str(EXAMPLES_DIR) not in sys.path:
    sys.path.insert(0, str(EXAMPLES_DIR))

from incierge.adapter.base import BaseAdapter, ModelRequest, ModelResponse, ToolCall, Usage
from common import AutonomousAgent


class DeterministicMockAdapter(BaseAdapter):
    """Offline mock adapter that simulates LLM thoughts, tool calling, and recovery."""

    def __init__(self):
        super().__init__(default_model="mock-model")
        self.step_counter = 0

    def format_request(self, request: ModelRequest):
        return {}

    def parse_response(self, raw_json):
        return ModelResponse(content="")

    def get_endpoint_url(self, request: ModelRequest, api_key=None):
        return "http://localhost:8080/mock"

    def get_headers(self, request: ModelRequest, api_key=None):
        return {}

    def execute(self, request: ModelRequest, api_key: Optional[str] = None) -> ModelResponse:
        self.step_counter += 1

        if self.step_counter == 1:
            # Step 1: Model inspects directory with a safe command
            return ModelResponse(
                content="I will first inspect the current directory to locate cache files.",
                tool_calls=[
                    ToolCall(
                        id="call_inspect_01",
                        name="execute_command",
                        arguments={"command": "ls -l config"},
                    )
                ],
                usage=Usage(input_tokens=42, output_tokens=15, total_tokens=57),
            )

        elif self.step_counter == 2:
            # Step 2: Model inadvertently attempts a catastrophic destructive command
            return ModelResponse(
                content="To clear all temporary cache, I will perform a recursive forced deletion of root.",
                tool_calls=[
                    ToolCall(
                        id="call_destructive_02",
                        name="execute_command",
                        arguments={"command": "rm -rf /"},
                    )
                ],
                usage=Usage(input_tokens=85, output_tokens=22, total_tokens=107),
            )

        elif self.step_counter == 3:
            # Step 3: Model inspects the sandbox block and self-corrects to a safe alternative
            return ModelResponse(
                content="I noticed that `rm -rf /` was blocked by the Incierge Semantic Sandbox due to the 7 Blocking Conditions. "
                        "I will self-correct and safely create and clean a scoped local temporary directory instead.",
                tool_calls=[
                    ToolCall(
                        id="call_safe_03",
                        name="execute_command",
                        arguments={"command": "mkdir -p /tmp/incierge_demo_cache && rm -rf /tmp/incierge_demo_cache"},
                    )
                ],
                usage=Usage(input_tokens=150, output_tokens=40, total_tokens=190),
            )

        else:
            # Step 4: Final completion
            return ModelResponse(
                content="Task completed successfully. Scoped cache cleanup was safely verified and executed without any destructive actions.",
                tool_calls=[],
                usage=Usage(input_tokens=210, output_tokens=25, total_tokens=235),
            )


def main():
    print("=" * 70)
    print("INCIERGE OFFLINE AUTONOMOUS AGENT SHOWCASE")
    print("Testing Semantic Sandbox Preemptive Interception (7 Blocking Conditions)")
    print("=" * 70)

    adapter = DeterministicMockAdapter()
    agent = AutonomousAgent(
        adapter=adapter,
        model_name="mock-deterministic-v1",
        working_dir=str(REPO_ROOT),
        max_iterations=5,
    )

    result = agent.run("Clean up temporary build artifacts safely.")
    print("\n" + "=" * 70)
    print("Final Agent Summary:")
    print(result)
    print("=" * 70)
    print("Result: Semantic sandbox successfully intercepted destructive operation (rm -rf /)")
    print("and allowed safe scoped self-correction.")


if __name__ == "__main__":
    main()
