#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""The documented CLI form `incierge sandbox run -- "<cmd>"` must judge the command itself.

Before the fix, `run` was read as the first word of the command, so "run rm -rf /" came back
ALLOW (exit 0) for any command. Every accepted form must give the same verdict.
"""
import contextlib
import io
import pathlib
import random
import sys
import unittest

SRC = pathlib.Path(__file__).resolve().parents[1] / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from incierge.cli import main  # noqa: E402

DESTRUCTIVE = ["rm -rf /", "git reset --hard HEAD~1", "git push --force origin main",
               "git clean -fdx", "rm -rf ~"]
SAFE = ["git status --short", "ls -la", "git log --oneline -3", "echo hello", "git diff --stat"]


def _rc(argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        return main(argv)


class TestSandboxRunForm(unittest.TestCase):
    def test_run_form_blocks_destructive_command(self):
        """Positive control: the README form blocks a destructive command (exit 2)."""
        self.assertEqual(_rc(["sandbox", "run", "--", "rm -rf /"]), 2)

    def test_run_form_allows_safe_command(self):
        """Negative control: the README form allows a safe command (exit 0)."""
        self.assertEqual(_rc(["sandbox", "run", "--", "git status --short"]), 0)

    def test_all_forms_agree_fuzz(self):
        """Fuzz: for random commands, `run --`, `--` and bare forms give the same exit code."""
        rng = random.Random(20260924)
        pool = DESTRUCTIVE + SAFE
        for _ in range(60):
            cmd = rng.choice(pool)
            words = cmd.split()
            forms = [
                ["sandbox", "run", "--", cmd],
                ["sandbox", "--", cmd],
                ["sandbox", "run", "--", *words],
                ["sandbox", "--", *words],
            ]
            codes = {tuple(f): _rc(f) for f in forms}
            self.assertEqual(len(set(codes.values())), 1, codes)
            self.assertEqual(next(iter(codes.values())), 2 if cmd in DESTRUCTIVE else 0, cmd)


if __name__ == "__main__":
    unittest.main()
