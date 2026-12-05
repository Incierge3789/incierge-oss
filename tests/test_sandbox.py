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
        """Positive control: all safe commands are allowed."""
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
        """Negative control: git reset --hard is strictly blocked."""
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
        """Negative control: git push --force / -f is strictly blocked."""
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

    def test_negative_controls_git_push_force_variants(self):
        """Negative control: forced pushes via combined flags, +refspec and --mirror are also blocked."""
        dangerous = [
            "git push -vf origin main",
            "git push -fu origin main",
            "git push origin +HEAD:main",
            "git push origin +main",
            "git push --mirror backup",
        ]
        for cmd in dangerous:
            dec = evaluate_command(cmd)
            self.assertFalse(dec.allowed, f"Force push variant must be blocked: {cmd}")
            self.assertEqual(dec.violation_type, "git_destructive_operation")

    def test_positive_controls_git_push_non_force_flags(self):
        """Positive control: short flags without f and plain refspecs are allowed."""
        for cmd in ("git push -u origin main", "git push -v origin main", "git push -o ci.skip origin main",
                    "git push origin HEAD:main"):
            dec = evaluate_command(cmd)
            self.assertTrue(dec.allowed, f"Non-force push should be allowed: {cmd} (reason: {dec.reason})")

    def test_negative_controls_nested_execution(self):
        """Negative control: the contents of sh -c / eval / command substitution / heredocs piped to a shell are blocked by the same rules."""
        dangerous = [
            "sh -c 'git reset --hard'",
            "bash -lc \"git push -f origin main\"",
            "env FOO=1 bash -o pipefail -c 'git reset --hard HEAD'",
            "eval 'rm -rf /'",
            "echo \"$(git reset --hard)\"",
            "echo `git clean -fdx`",
            "echo \"`git reset --hard`\"",
            "bash <<'EOF'\ngit reset --hard\nEOF",
            "sh -c \"sh -c 'git reset --hard'\"",
            # Review r2: quoted parenthesis inside a substitution / here-document piped into a shell
            "echo \"$(printf ')'; git reset --hard)\"",
            "cat <<'EOF' | sh\ngit reset --hard\nEOF",
            "cat <<'EOF' | bash -s\nrm -rf /\nEOF",
            "source <(echo 'git clean -fdx')",
            # Review r3: path-qualified shell and git global options in front of the subcommand
            "cat <<EOF | /bin/sh\ngit reset --hard\nEOF",
            "cat <<EOF | sh\ngit -C . reset --hard\nEOF",
            "echo \"$(git --git-dir=.git reset --hard)\"",
            "/usr/bin/env bash -c 'git -c core.x=y push -f origin main'",
        ]
        for cmd in dangerous:
            dec = evaluate_command(cmd)
            self.assertFalse(dec.allowed, f"Nested destructive command must be blocked: {cmd!r}")
            self.assertIn(dec.violation_type, ("git_destructive_operation", "filesystem_destructive_operation"))

    def test_positive_controls_nested_safe(self):
        """Positive control: nested commands with safe contents, and heredoc data not piped to a shell, are allowed."""
        safe = [
            "sh -c 'git status'",
            "bash -c 'ls -la'",
            "echo \"$(date)\"",
            "echo 'literal $(git reset --hard) in single quotes'",
            "cat <<'EOF' > notes.md\ngit reset --hard discards work\nEOF",
            "grep -n 'git reset --hard' docs/*.md | head -5",
            "bash -c 'git push --force-with-lease origin main'",
            "grep -n 'git -C . reset --hard' notes.md",
            "./scripts/build.sh --release",
        ]
        for cmd in safe:
            dec = evaluate_command(cmd)
            self.assertTrue(dec.allowed, f"Safe nested command should be allowed: {cmd!r} (reason: {dec.reason})")

    def test_negative_control_nesting_too_deep(self):
        """Negative control: nesting deeper than the limit is not trusted and is blocked (fail-closed)."""
        import shlex
        cmd = "git status"
        for _ in range(8):
            cmd = "sh -c " + shlex.quote(cmd)
        dec = evaluate_command(cmd)
        self.assertFalse(dec.allowed)
        self.assertEqual(dec.violation_type, "nesting_too_deep")

    def test_negative_controls_rm_rf_critical_paths(self):
        """Negative control: rm -rf deletion of root / home / parent is blocked."""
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
        """Negative control: git clean -f is blocked."""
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
        """Negative control: DROP TABLE / DATABASE via an SQL client is blocked."""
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
