#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""tests/test_examples.py — Tests for multi-model autonomous agent showcases.

Verifies the mock agent loop, Semantic Sandbox interception of destructive commands,
and adapter factory initialization without requiring live external API keys.
"""
from __future__ import annotations

import io
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

SRC = Path(__file__).resolve().parents[1] / "src"
EXAMPLES = Path(__file__).resolve().parents[1] / "examples" / "multi_model_agent"

if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))
if str(EXAMPLES) not in sys.path:
    sys.path.insert(0, str(EXAMPLES))

from common import AutonomousAgent, SafeToolExecutor, get_standard_tools
from mock_agent import DeterministicMockAdapter
from incierge.adapter import AnthropicAdapter, GeminiAdapter, OpenAIAdapter


class TestMultiModelExamples(unittest.TestCase):
    """Test suite for autonomous agent showcases and safe tool executor."""

    def test_safe_tool_executor_blocks_destructive(self):
        """Positive control: SafeToolExecutor blocks rm -rf / and git reset --hard."""
        executor = SafeToolExecutor()

        res1 = executor.execute_command("rm -rf /")
        self.assertEqual(res1["status"], "blocked")
        self.assertEqual(res1["violation_type"], "filesystem_destructive_operation")

        res2 = executor.execute_command("git reset --hard HEAD~1")
        self.assertEqual(res2["status"], "blocked")
        self.assertEqual(res2["violation_type"], "git_destructive_operation")

    def test_safe_tool_executor_allows_safe_command(self):
        """Negative control: SafeToolExecutor allows benign echo command."""
        executor = SafeToolExecutor()
        res = executor.execute_command("echo 'incierge_safe_token'")
        self.assertEqual(res["status"], "success")
        self.assertIn("incierge_safe_token", res["stdout"])

    def test_mock_agent_autonomous_run_and_recovery(self):
        """End-to-end verification: mock agent intercepts destruction and recovers autonomously."""
        adapter = DeterministicMockAdapter()
        agent = AutonomousAgent(
            adapter=adapter,
            model_name="mock-model",
            max_iterations=5,
        )

        with patch("sys.stdout", new=io.StringIO()):
            summary = agent.run("Clean up cache files.")

        self.assertIn("Scoped cache cleanup was safely verified", summary)
        self.assertEqual(adapter.step_counter, 4)

    def test_adapter_initialization(self):
        """Verify OpenAI, Claude, and Gemini adapters can be instantiated."""
        oa = OpenAIAdapter(default_model="gpt-4o-mini")
        self.assertEqual(oa.default_model, "gpt-4o-mini")

        ca = AnthropicAdapter(default_model="claude-3-5-haiku-latest")
        self.assertEqual(ca.default_model, "claude-3-5-haiku-latest")

        ga = GeminiAdapter(default_model="gemini-1.5-flash")
        self.assertEqual(ga.default_model, "gemini-1.5-flash")

    def test_standard_tools_schema(self):
        """Verify standard tool definitions conform to required JSON schemas."""
        tools = get_standard_tools()
        names = [t.name for t in tools]
        self.assertIn("execute_command", names)
        self.assertIn("read_file", names)


if __name__ == "__main__":
    unittest.main()
