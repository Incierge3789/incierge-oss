#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Controls for the tautological-control gate. **This check is itself subject to the gate.**

  A. **Positive**: it fires when one tautological control is created
  B. **False positive**: it does not fire on a correct control
  C. **Unmeasurable**: rc=2 if the control files cannot be enumerated
  D. Exceptions use a path-set ratchet (not reverted to a count comparison)
  E. The gate is wired into pre-commit (not advisory)
"""
from __future__ import annotations

import importlib.util
import json
import os
import pathlib
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
REPO = HERE.parent.parent
spec = importlib.util.spec_from_file_location(
    "tcg", REPO / "scripts/tautological_control_gate.py")
G = importlib.util.module_from_spec(spec)
spec.loader.exec_module(G)

FAILED = []


def check(name, cond, detail=""):
    print(f"  {'PASS' if cond else 'FAIL'} {name}" + (f" — {detail}" if not cond else ""))
    if not cond:
        FAILED.append(name)


TAUTOLOGICAL = '''
import importlib.util
SUBJ = importlib.util.spec_from_file_location("x", "/dev/null")


def check(n, c, d=""):
    pass


check("tautological", True)
check("constant comparison", 1 == 1)
'''
HONEST = '''
import importlib.util
spec = importlib.util.spec_from_file_location("x", __file__)
SUBJ = importlib.util.module_from_spec(spec)


def check(n, c, d=""):
    pass


check("measured", SUBJ.__name__ == "x")
'''

print("== A/B. positive / false positive ==")
with tempfile.TemporaryDirectory() as tmp:
    bad = pathlib.Path(tmp, "test_bad.py")
    bad.write_text(TAUTOLOGICAL, encoding="utf-8")
    good = pathlib.Path(tmp, "test_good.py")
    good.write_text(HONEST, encoding="utf-8")
    rb = G.scan_file(bad)
    rg = G.scan_file(good)
    check("A1 **positive**: detects a tautological control", len(rb["findings"]) >= 2, str(rb))
    check("A2 names the offending line", all(f["line"] > 0 for f in rb["findings"]
                                          if f["kind"] == "constant"), str(rb))
    check("B1 **false-positive control**: does not fire on a control that measures",
          rg["findings"] == [], str(rg))
    # **Control showing the check is not tautological**: the two results actually differ
    check("B2 positive and false-positive results actually differ (the control itself is not tautological)",
          len(rb["findings"]) != len(rg["findings"]),
          f'{len(rb["findings"])} vs {len(rg["findings"])}')

print("== C. when the population cannot be measured ==")
with tempfile.TemporaryDirectory() as tmp:
    rep = G.audit(pathlib.Path(tmp))       # no control files at all
    check("C1 measurable=false if enumeration fails", rep["measurable"] is False, str(rep)[:120])
    check("C2 states that an empty population is never read as zero", "never read as zero findings" in rep.get("why", ""),
          rep.get("why", ""))
    rc, msg, _ = G.check_staged(pathlib.Path(tmp))
    check("C3 rc=2 if staged files cannot be enumerated", rc == 2, f"rc={rc} {msg}")
_real = G.EXCEPTIONS
try:
    G.EXCEPTIONS = pathlib.Path("/nonexistent/exc.json")
    rc, msg, _ = G.check_staged(REPO)
    check("C4 rc=2 if the exceptions ledger cannot be read (not passed as an empty set)", rc == 2, f"rc={rc}")
finally:
    G.EXCEPTIONS = _real

print("== D/E. ratchet and wiring ==")
exc = G.load_exceptions()
check("D1 exceptions ledger exists", "error" not in exc, str(exc)[:100])
check("D2 has a rule comparing path sets", "path set" in exc.get("rule", ""), str(exc)[:120])
src = (REPO / "scripts/tautological_control_gate.py").read_text(encoding="utf-8")
check("D3 implementation uses set operations (not reverted to count comparison)", "now - prev_paths" in src)
pc = (REPO / "scripts/hooks/pre-commit").read_text(encoding="utf-8", errors="replace")
check("E1 wired into pre-commit (not advisory)",
      "tautological_control_gate.py" in pc and "fail=1" in
      pc.split("tautological_control_gate.py", 1)[1][:400])

print("== F. this check itself passes the gate (self-application) ==")
self_scan = G.scan_file(pathlib.Path(__file__))
check("F1 this check file itself has no tautological control", self_scan["findings"] == [], str(self_scan))

print(f"\ntautological-control-gate: PASS {12 - len(FAILED)} / FAIL {len(FAILED)}")
sys.exit(1 if FAILED else 0)
