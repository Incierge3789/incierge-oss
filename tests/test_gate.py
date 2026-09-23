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
        """陽性対照: 規約語彙を持つ正しいコードが conforms と判定されることを検証。"""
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
        """陰性対照: 母集団を組むのに語彙が無いコードが violates と判定されることを検証。"""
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
        """陰性対照: 恒真アサーション (assert True) が検出されることを検証。"""
        with tempfile.TemporaryDirectory() as td:
            f = pathlib.Path(td) / "taut.py"
            f.write_text("assert True\n", encoding="utf-8")
            findings = check_tautological(f)
            self.assertGreater(len(findings), 0)
            self.assertIn("恒真", findings[0]["why"])


if __name__ == "__main__":
    unittest.main()
