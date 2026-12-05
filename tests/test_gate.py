#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Unit Tests for incierge.gate.selfcheck."""
import pathlib
import sys
import tempfile
import unittest

SRC = pathlib.Path(__file__).resolve().parents[1] / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from incierge.gate.selfcheck import check_empty_judgement, check_precommit, check_tautological


class TestGateSelfcheck(unittest.TestCase):
    def test_empty_judgement_positive_control(self):
        """Positive control: correct code that carries the convention vocabulary is judged conforms."""
        with tempfile.TemporaryDirectory() as td:
            f = pathlib.Path(td) / "conforming.py"
            f.write_text(
                'import pathlib\n'
                '# 走査不能 / 0 件と読まない\n'
                'files = list(pathlib.Path(".").glob("*.py"))\n',
                encoding="utf-8"
            )
            res = check_empty_judgement(f)
            self.assertEqual(res["verdict"], "conforms")

    def test_empty_judgement_negative_control(self):
        """Negative control: code that builds a population without the vocabulary is judged violates."""
        with tempfile.TemporaryDirectory() as td:
            f = pathlib.Path(td) / "violating.py"
            f.write_text(
                'import pathlib\n'
                'files = list(pathlib.Path(".").glob("*.py"))\n',
                encoding="utf-8"
            )
            res = check_empty_judgement(f)
            self.assertEqual(res["verdict"], "violates")

    def test_tautological_negative_control(self):
        """Negative control: a tautological assertion (assert True) is detected."""
        with tempfile.TemporaryDirectory() as td:
            f = pathlib.Path(td) / "taut.py"
            f.write_text("assert True\n", encoding="utf-8")
            findings = check_tautological(f)
            self.assertGreater(len(findings), 0)
            self.assertIn("tautological", findings[0]["why"])


if __name__ == "__main__":
    unittest.main()
