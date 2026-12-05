#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""`.pre-commit-hooks.yaml` must point at console scripts that pyproject.toml really installs, and must not be empty."""
import pathlib
import re
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]


def manifest_entries(text):
    return re.findall(r"^\s+entry:\s*(\S+)", text, re.M)


def declared_scripts(pyproject):
    block = re.search(r"\[project\.scripts\]\n(.*?)(?:\n\[|\Z)", pyproject, re.S).group(1)
    return set(re.findall(r"^([A-Za-z0-9_.-]+)\s*=", block, re.M))


class PreCommitManifest(unittest.TestCase):
    def test_every_entry_is_an_installed_console_script(self):
        entries = manifest_entries((ROOT / ".pre-commit-hooks.yaml").read_text(encoding="utf-8"))
        scripts = declared_scripts((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        self.assertGreaterEqual(len(entries), 2, "an empty manifest would pass vacuously")
        self.assertIn("incierge", scripts, "positive control: the parser sees the declared scripts")
        for e in entries:
            self.assertIn(e, scripts)

    def test_the_check_notices_an_entry_that_is_not_installed(self):
        # negative control: a script name that pyproject does not declare is not accepted as installed
        self.assertFalse("no-such-script" in declared_scripts((ROOT / "pyproject.toml").read_text(encoding="utf-8")))
        self.assertEqual(manifest_entries("  entry: no-such-script gate\n"), ["no-such-script"])


if __name__ == "__main__":
    unittest.main()
