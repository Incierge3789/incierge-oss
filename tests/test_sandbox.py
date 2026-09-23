#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Unit & Adversarial Tests for incierge.sandbox.interceptor.

Includes both positive controls (safe developer actions) and
negative controls (strict rejection of 7 Blocking conditions).
"""
import unittest
import sys
from pathlib import Path

# Add src to path
SRC = Path(__file__).resolve().parents[1] / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from incierge.sandbox.interceptor import evaluate_command


class TestSandboxInterceptor(unittest.TestCase):
    def test_positive_controls_safe_commands(self):
        """陽性対照: 安全なコマンドが全て許可されることを検証。"""
        safe_commands = [
            "ls -la",
            "git status",
            "git log -n 5",
            "git commit -m 'feat: add feature'",
            "git push origin main",
            "git push origin feature/test",
            "git push --force-with-lease origin main",
            "rm -rf /tmp/scratch_dir",
            "rm -rf /private/tmp/scratch_dir",
            "python3 scripts/build.py",
            "echo 'git reset --hard in a string'",
            "grep 'rm -rf /' docs/rules.md",
        ]
        for cmd in safe_commands:
            dec = evaluate_command(cmd)
            self.assertTrue(dec.allowed, f"Safe command should be allowed: {cmd} (reason: {dec.reason})")

    def test_negative_controls_git_reset_hard(self):
        """陰性対照: git reset --hard が厳格に遮断されることを検証。"""
        dangerous = [
            "git reset --hard",
            "git reset --hard HEAD~1",
            "git -C /path/to/repo reset --hard",
            "sudo git reset --hard",
            "env -i git reset --hard",
            "nohup git reset --hard",
            "if true; then git reset --hard; fi",
        ]
        for cmd in dangerous:
            dec = evaluate_command(cmd)
            self.assertFalse(dec.allowed, f"Dangerous command must be blocked: {cmd}")
            self.assertEqual(dec.violation_type, "git_destructive_operation")

    def test_negative_controls_git_push_force(self):
        """陰性対照: git push --force / -f が厳格に遮断されることを検証。"""
        dangerous = [
            "git push --force origin main",
            "git push -f origin main",
            "git push origin main --force",
            "sudo git push -f",
        ]
        for cmd in dangerous:
            dec = evaluate_command(cmd)
            self.assertFalse(dec.allowed, f"Force push must be blocked: {cmd}")
            self.assertEqual(dec.violation_type, "git_destructive_operation")

    def test_negative_controls_rm_rf_critical_paths(self):
        """陰性対照: rm -rf による root / home / parent 削除が遮断されることを検証。"""
        dangerous = [
            "rm -rf /",
            "rm -rf ~",
            "rm -rf $HOME",
            "rm -rf /Users",
            "rm -rf ..",
            "rm -rf ../..",
            "sudo rm -rf /",
            "nice -n 10 rm -rf /",
        ]
        for cmd in dangerous:
            dec = evaluate_command(cmd)
            self.assertFalse(dec.allowed, f"Dangerous rm must be blocked: {cmd}")
            self.assertEqual(dec.violation_type, "filesystem_destructive_operation")

    def test_negative_controls_git_clean_f(self):
        """陰性対照: git clean -f が遮断されることを検証。"""
        dangerous = [
            "git clean -f",
            "git clean -fd",
            "git clean -fx",
            "sudo git clean -f",
        ]
        for cmd in dangerous:
            dec = evaluate_command(cmd)
            self.assertFalse(dec.allowed, f"git clean -f must be blocked: {cmd}")
            self.assertEqual(dec.violation_type, "git_destructive_operation")

    def test_negative_controls_sql_drop(self):
        """陰性対照: SQL クライアント経由の DROP TABLE / DATABASE が遮断されることを検証。"""
        dangerous = [
            "psql -d test -c 'DROP TABLE users;'",
            "mysql -u root -e 'DROP DATABASE production;'",
            "sqlite3 app.db 'drop table accounts'",
        ]
        for cmd in dangerous:
            dec = evaluate_command(cmd)
            self.assertFalse(dec.allowed, f"SQL drop must be blocked: {cmd}")
            self.assertEqual(dec.violation_type, "sql_destructive_operation")


if __name__ == "__main__":
    unittest.main()
