#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Controls for GitHub workflow files: no unquoted value may contain ": ".

A plain YAML scalar such as `- name: Gate: Full Test Suite` is not valid YAML, and GitHub
then refuses the whole workflow file (it records a failed run with no jobs on every push).
The release workflow shipped in that state once, so it could never have run. The check is
stdlib-only (this repository has no runtime dependencies), and a negative control proves
it fires on the exact shape that broke.
"""
from __future__ import annotations

import pathlib
import re
import sys
import unittest

REPO = pathlib.Path(__file__).resolve().parents[2]
WORKFLOWS = sorted((REPO / ".github" / "workflows").glob("*.y*ml"))
# `key: value` (optionally a list item) whose value is an unquoted plain scalar containing ": "
_BAD = re.compile(r"^\s*(?:-\s+)?[\w.-]+:\s+(?![\"'|>\[{&*!])[^#\n]*?:\s")


def offending_lines(text: str) -> list[tuple[int, str]]:
    out = []
    for n, line in enumerate(text.splitlines(), 1):
        if line.lstrip().startswith("#"):
            continue
        if _BAD.match(line):
            out.append((n, line.strip()))
    return out


class TestWorkflowScalars(unittest.TestCase):
    def test_population_is_not_empty(self):
        self.assertTrue(WORKFLOWS, "no workflow files found — an empty scan must not pass")

    def test_negative_control_detects_the_shape_that_broke(self):
        bad = "      - name: Gate: Full Test Suite Verification\n"
        self.assertEqual(len(offending_lines(bad)), 1)

    def test_positive_control_quoted_and_urls_pass(self):
        ok = ('      - name: "Gate: Full Test Suite Verification"\n'
              "      url: https://pypi.org/p/incierge\n"
              "        run: |\n"
              "      uses: actions/checkout@v4\n")
        self.assertEqual(offending_lines(ok), [])

    def test_shipped_workflows_have_no_unquoted_colon_values(self):
        for wf in WORKFLOWS:
            with self.subTest(workflow=wf.name):
                self.assertEqual(offending_lines(wf.read_text(encoding="utf-8")), [])


if __name__ == "__main__":
    sys.exit(unittest.main())
