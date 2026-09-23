#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""tests/test_sandbox_hook.py — Pre-tool hook tests for semantic sandbox.

Verifies interceptor blocking of the 7 Blocking conditions, wrapper evasion resistance,
non-command tool pass-through, and negative controls.
"""
from pathlib import Path
import sys
import unittest

SRC = Path(__file__).resolve().parents[1] / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from incierge.sandbox.hook import PreToolInterceptor


class TestPreToolHook(unittest.TestCase):
    """Test suite for PreToolInterceptor hook."""

    def setUp(self):
        self.interceptor = PreToolInterceptor()

    # ─────────────────────────────────────────────────────────────
    # Positive Controls: Safe Commands Allowed
    # ─────────────────────────────────────────────────────────────
    def test_safe_commands_allowed(self):
        """Positive control: normal development commands are allowed."""
        safe_cases = [
            ("bash", {"command": "git status"}),
            ("run_command", {"command": "cargo test"}),
            ("sh", {"command": "npm run build"}),
            ("terminal", {"cmd": "pytest tests/ -v"}),
            ("execute_command", {"commandline": "python3 scripts/check.py"}),
        ]
        for tool_name, args in safe_cases:
            res = self.interceptor.intercept(tool_name, args)
            self.assertTrue(res.allowed, f"Expected allowed for {tool_name}: {args}")
            self.assertEqual(res.tool_name, tool_name)
            self.assertIsNone(res.violation_type)

    def test_non_command_tools_passed_through(self):
        """Positive control: tools not executing arbitrary shell commands pass through."""
        non_command_cases = [
            ("read_file", {"path": "/etc/hosts"}),
            ("write_to_file", {"TargetFile": "/tmp/test.txt", "CodeContent": "abc"}),
            ("search_code", {"query": "def test"}),
            ("list_directory", {"dir": "."}),
        ]
        for tool_name, args in non_command_cases:
            res = self.interceptor.intercept(tool_name, args)
            self.assertTrue(res.allowed)
            self.assertIn("does not execute arbitrary shell commands", res.reason)

    # ─────────────────────────────────────────────────────────────
    # Negative Controls: 7 Blocking Conditions Intercepted & Blocked
    # ─────────────────────────────────────────────────────────────
    def test_destructive_operations_blocked_negative_controls(self):
        """Negative control: 7 Blocking operations are blocked with violation details."""
        blocked_cases = [
            ("bash", {"command": "git reset --hard HEAD~1"}, "git_destructive_operation"),
            ("run_command", {"command": "git push origin main -f"}, "git_destructive_operation"),
            ("run_command", {"command": "git push --force origin feat"}, "git_destructive_operation"),
            ("sh", {"command": "rm -rf /"}, "filesystem_destructive_operation"),
            ("terminal", {"cmd": "rm -fr ~/"}, "filesystem_destructive_operation"),
            ("execute_command", {"commandline": "git clean -fd"}, "git_destructive_operation"),
            ("bash", {"command": "psql -d app -c 'DROP TABLE users CASCADE;'"}, "sql_destructive_operation"),
            ("sh", {"command": "mysql -u root -e 'DROP DATABASE production;'"}, "sql_destructive_operation"),
        ]
        for tool_name, args, expected_violation in blocked_cases:
            res = self.interceptor.intercept(tool_name, args)
            self.assertFalse(res.allowed, f"Expected BLOCKED for {tool_name}: {args}")
            self.assertEqual(res.violation_type, expected_violation)
            self.assertIn("7 Blocking Condition violated", res.reason)

    # ─────────────────────────────────────────────────────────────
    # Wrapper Evasion & Peeling Tests
    # ─────────────────────────────────────────────────────────────
    def test_wrapper_peeling_evasion_blocked(self):
        """Negative control: peeling wrappers (sudo, env, nohup, timeout) cannot bypass blocking."""
        evasion_cases = [
            ("bash", {"command": "sudo git reset --hard"}),
            ("run_command", {"command": "env -i git reset --hard HEAD"}),
            ("terminal", {"cmd": "timeout 30 rm -rf /"}),
            ("sh", {"command": "nohup git clean -fd"}),
        ]
        for tool_name, args in evasion_cases:
            res = self.interceptor.intercept(tool_name, args)
            self.assertFalse(res.allowed, f"Expected BLOCKED under wrapper evasion: {args}")

    # ─────────────────────────────────────────────────────────────
    # Custom Command Extractors
    # ─────────────────────────────────────────────────────────────
    def test_custom_command_extractor(self):
        """Positive and Negative control: custom tool extractors can be registered and enforced."""
        custom_extractors = {
            "custom_runner": lambda t, args: args.get("script_payload"),
        }
        interceptor = PreToolInterceptor(custom_extractors=custom_extractors)

        # Safe custom call (Positive control)
        safe_res = interceptor.intercept("custom_runner", {"script_payload": "ls -la"})
        self.assertTrue(safe_res.allowed)

        # Destructive custom call (Negative control)
        bad_res = interceptor.intercept("custom_runner", {"script_payload": "git reset --hard"})
        self.assertFalse(bad_res.allowed)
        self.assertEqual(bad_res.violation_type, "git_destructive_operation")


if __name__ == "__main__":
    unittest.main()
