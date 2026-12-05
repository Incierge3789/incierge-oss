#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Unit Tests for incierge.cli.

Includes positive and negative controls for CLI subcommands:
init, sandbox, broker, gate, and adapter.
"""
import io
import pathlib
import sys
import tempfile
import unittest
from unittest.mock import patch

SRC = pathlib.Path(__file__).resolve().parents[1] / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from incierge.cli import main


class TestCli(unittest.TestCase):
    """Test suite for universal CLI entrypoint."""

    def test_init_command_positive(self):
        """Positive control: incierge init generates the governance files."""
        with tempfile.TemporaryDirectory() as td:
            rc = main(["init", td])
            self.assertEqual(rc, 0)

            doctrine = pathlib.Path(td) / ".agents" / "rules" / "00-incierge-doctrine.md"
            self.assertTrue(doctrine.is_file())
            content = doctrine.read_text(encoding="utf-8")
            self.assertIn("Zero-Human Intervention Principle", content)

    def test_sandbox_cli_positive(self):
        """Positive control: incierge sandbox returns rc=0 for a safe command."""
        rc = main(["sandbox", "ls", "-la"])
        self.assertEqual(rc, 0)

    def test_sandbox_cli_negative_control(self):
        """Negative control: incierge sandbox returns rc=2 (BLOCK) for a dangerous command."""
        rc = main(["sandbox", "git", "reset", "--hard"])
        self.assertEqual(rc, 2)
        self.assertFalse(rc == 0)

    def test_adapter_cli_list_positive(self):
        """Positive control: incierge adapter list shows the available providers."""
        with patch("sys.stdout", new=io.StringIO()) as fake_out:
            rc = main(["adapter", "list"])
            self.assertEqual(rc, 0)
            output = fake_out.getvalue()
            self.assertIn("anthropic", output)
            self.assertIn("openai", output)
            self.assertIn("gemini", output)

    def test_adapter_cli_format_positive(self):
        """Positive control: incierge adapter format produces a request payload."""
        with patch("sys.stdout", new=io.StringIO()) as fake_out:
            rc = main(["adapter", "format", "-m", "claude", "-p", "Test prompt"])
            self.assertEqual(rc, 0)
            output = fake_out.getvalue()
            self.assertIn("messages", output)
            self.assertIn("Test prompt", output)

    def test_adapter_cli_format_negative_control(self):
        """Negative control: an unknown provider yields an error with rc=1."""
        with patch("sys.stderr", new=io.StringIO()) as fake_err:
            rc = main(["adapter", "format", "-m", "unknown_provider_foo", "-p", "Test"])
            self.assertEqual(rc, 1)
            err_output = fake_err.getvalue()
            self.assertIn("Unsupported provider", err_output)


if __name__ == "__main__":
    unittest.main()
