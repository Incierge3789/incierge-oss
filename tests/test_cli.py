#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Unit Tests for incierge.cli."""
import pathlib
import sys
import tempfile
import unittest

SRC = pathlib.Path(__file__).resolve().parents[1] / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from incierge.cli import main


class TestCli(unittest.TestCase):
    def test_init_command(self):
        """incierge init でガバナンスファイルが生成されることを検証。"""
        with tempfile.TemporaryDirectory() as td:
            rc = main(["init", td])
            self.assertEqual(rc, 0)

            doctrine = pathlib.Path(td) / ".agents" / "rules" / "00-incierge-doctrine.md"
            self.assertTrue(doctrine.is_file())
            content = doctrine.read_text(encoding="utf-8")
            self.assertIn("Zero-Human Intervention Principle", content)

    def test_sandbox_cli_positive(self):
        """incierge sandbox で安全なコマンドが rc=0 となることを検証。"""
        rc = main(["sandbox", "ls", "-la"])
        self.assertEqual(rc, 0)

    def test_sandbox_cli_negative(self):
        """incierge sandbox で危険なコマンドが rc=2 (BLOCK) となることを検証。"""
        rc = main(["sandbox", "git", "reset", "--hard"])
        self.assertEqual(rc, 2)


if __name__ == "__main__":
    unittest.main()
