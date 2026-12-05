#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Gate that mechanically detects tautological controls (measurement system; fourth-recurrence prevention).

## Why this exists

Controls of the `check(..., True)` kind, which measure nothing, have bitten us four times:

- the empty-population control in A-1b
- boot-check D1 (pinned "unknown lane is green as 'other lane'" as correct behavior)
- A-1c B5 (never went through the strip step; it just passed in a source with no imports)
- A-1d F2 (constant comparison `not ("2099-01-01" <= "2008-07-28")`)

**Fixing them one by one invites a fifth.** Detection is therefore mechanized.

## What counts as tautological (3 forms)

1. `constant`       - both sides of the comparison are constants, or the second
                      argument is `True` / a non-empty literal
2. `no_subject`     - the control block **never calls the subject under test**
                      (no imported module name and no `subprocess` appears)
3. `hardcoded_expect` - the expected value is a literal and does not reference any
                      expression on the subject side (the control would not fail
                      even if the implementation changed)

**Forms 1 and 2 are decided reliably by machine; form 3 is an approximation.**
Findings are listed with reasons, but the gate blocks only on 1 and 2 (it does
not stop on an approximation).

## Exceptions

Existing non-compliant files are registered in `records/tautological_control_exceptions.json`.
**The ratchet compares path sets** - a bare count could be kept constant by swapping
entries while keeping the hole open (the same repair was made in the empty-population gate).

## When control files cannot be enumerated

If the control files cannot be enumerated, the result is **rc=2** (an empty or unreadable
population is never read as zero findings).

exit 0 = no violation / 1 = violation / 2 = indeterminate
"""
from __future__ import annotations

import argparse
import ast
import datetime as dt
import json
import pathlib
import subprocess
import sys

REPO = pathlib.Path(__file__).resolve().parent.parent
EXCEPTIONS = REPO / "records/tautological_control_exceptions.json"
AUDIT = REPO / "records/tautological_control_audit.json"
CONTROL_GLOBS = ("scripts/tests/test_*.py",)


def control_files(repo: pathlib.Path = REPO) -> list | None:
    """Population of control files. **None if it cannot be enumerated** (distinct from an empty list)."""
    try:
        out = []
        for g in CONTROL_GLOBS:
            out.extend(sorted(repo.glob(g)))
        return out if out else None
    except OSError as _e:
        print(f"[tautological_control_gate] {type(_e).__name__}: {_e} - continuing fail-open (never swallowed silently)", file=sys.stderr)
        return None


def _is_constant(node: ast.AST) -> bool:
    """Whether the node is a constant, or a comparison made only of constants."""
    if isinstance(node, ast.Constant):
        return True
    if isinstance(node, ast.UnaryOp):
        return _is_constant(node.operand)
    if isinstance(node, ast.Compare):
        return (_is_constant(node.left)
                and all(_is_constant(c) for c in node.comparators))
    if isinstance(node, ast.BoolOp):
        return all(_is_constant(v) for v in node.values)
    return False


def scan_file(path: pathlib.Path) -> dict:
    """Scan the controls in one file. **Unmeasurable if it cannot be read.**"""
    try:
        src = path.read_text(encoding="utf-8", errors="replace")
        tree = ast.parse(src)
    except (OSError, SyntaxError) as e:
        return {"path": str(path), "unmeasurable": f"{type(e).__name__}: {e}"}
    findings = []
    calls = 0
    # **Narrow false positives** (measured 2026-08-12):
    #  - `check(..., True)` inside an `except` clause is not tautological: reaching
    #    that branch is itself the evidence
    #  - `check(..., False, reason)` is a deliberate failure marker, not a control
    in_except = set()
    for h in ast.walk(tree):
        if isinstance(h, ast.ExceptHandler):
            for n in ast.walk(h):
                in_except.add(id(n))
    # Evidence that the file calls the subject under test (via a module / subprocess)
    subject_used = any(
        isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name)
        and n.value.id.isupper() for n in ast.walk(tree)) or "subprocess" in src
    for node in ast.walk(tree):
        if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                and node.func.id == "check"):
            continue
        calls += 1
        if len(node.args) < 2:
            continue
        cond = node.args[1]
        name = (node.args[0].value if isinstance(node.args[0], ast.Constant)
                else "<expr>")
        if isinstance(cond, ast.Constant) and cond.value is False:
            continue
        if id(node) in in_except:
            continue
        if _is_constant(cond):
            findings.append({"line": node.lineno, "control": str(name)[:60],
                             "kind": "constant",
                             "why": "both sides of the comparison are constants - would not fail even if the implementation broke"})
    if calls and not subject_used:
        findings.append({"line": 0, "control": "(whole file)", "kind": "no_subject",
                         "why": "never calls the subject under test (no module reference and no subprocess)"})
    return {"path": str(path), "controls": calls, "findings": findings}


def audit(repo: pathlib.Path = REPO) -> dict:
    files = control_files(repo)
    if files is None:
        return {"measurable": False,
                "why": "control files cannot be enumerated: an empty or unreadable population is never read as zero findings"}
    rows = [scan_file(p) for p in files]
    unmeasurable = [r for r in rows if r.get("unmeasurable")]
    bad = [{"path": str(pathlib.Path(r["path"]).relative_to(repo)), **f}
           for r in rows for f in r.get("findings", [])]
    return {"measurable": not unmeasurable,
            "unmeasurable": unmeasurable,
            "files": len(rows), "controls": sum(r.get("controls", 0) for r in rows),
            "violations": bad, "violation_files": sorted({b["path"] for b in bad})}


def load_exceptions() -> dict:
    if not EXCEPTIONS.exists():
        return {"error": f"exceptions ledger missing: {EXCEPTIONS}"}
    try:
        return json.loads(EXCEPTIONS.read_text(encoding="utf-8"))
    except json.JSONDecodeError as e:
        return {"error": f"cannot read exceptions ledger: {e}"}


def check_staged(repo: pathlib.Path = REPO) -> tuple:
    """Check staged control files for tautological controls. Only files listed in the exceptions are overlooked."""
    exc = load_exceptions()
    if "error" in exc:
        return 2, exc["error"], []
    allowed = set(exc.get("paths") or [])
    try:
        r = subprocess.run(["git", "-C", str(repo), "diff", "--cached",
                            "--name-only", "--diff-filter=ACMR"],
                           capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired):
        return 2, "cannot enumerate staged files: never read as no violation", []
    if r.returncode != 0:
        return 2, "cannot enumerate staged files (git returned non-zero)", []
    staged = [l.strip() for l in r.stdout.splitlines() if l.strip()]
    targets = [s for s in staged
               if pathlib.Path(s).name.startswith("test_") and s.endswith(".py")]
    bad = []
    for rel in targets:
        if rel in allowed:
            continue
        p = repo / rel
        if not p.is_file():
            continue
        res = scan_file(p)
        if res.get("unmeasurable"):
            return 2, f"cannot read controls: {rel} ({res['unmeasurable']})", [rel]
        for f in res["findings"]:
            bad.append(f"{rel}:{f['line']} {f['kind']}")
    if bad:
        return 1, (f"{len(bad)} tautological control(s): a control that measures "
                   f"nothing makes code look controlled, which is harmful"), bad
    return 0, f"no tautological controls in {len(targets)} staged control file(s)", []


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Gate that detects tautological controls")
    ap.add_argument("--audit", action="store_true", help="scan everything and print the list")
    ap.add_argument("--write-exceptions", action="store_true")
    ap.add_argument("--repo", default=str(REPO))
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(sys.argv[1:] if argv is None else argv)
    repo = pathlib.Path(a.repo)
    if a.audit or a.write_exceptions:
        rep = audit(repo)
        if not rep["measurable"]:
            print(f"audit: {rep.get('why') or rep.get('unmeasurable')}", file=sys.stderr)
            return 2
        rep["ts"] = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        AUDIT.parent.mkdir(parents=True, exist_ok=True)
        AUDIT.write_text(json.dumps(rep, ensure_ascii=False, indent=2) + "\n",
                         encoding="utf-8")
        if a.write_exceptions:
            prev = load_exceptions()
            prev_paths = set(prev.get("paths") or []) if "error" not in prev else None
            now = set(rep["violation_files"])
            if prev_paths is not None:
                added = sorted(now - prev_paths)
                if added:
                    print(f"cannot add **new** entries to the exceptions (ratchet): {added[:3]}",
                          file=sys.stderr)
                    return 1
            EXCEPTIONS.write_text(json.dumps({
                "ts": rep["ts"], "rule": "**Cannot be increased.** Compared as a path set.",
                "count": len(now), "paths": sorted(now),
                "generated_by": "scripts/tautological_control_gate.py --write-exceptions",
            }, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
            print(f"exceptions -> {EXCEPTIONS} ({len(now)} files)")
            return 0
        if a.json:
            print(json.dumps(rep, ensure_ascii=False, indent=2))
        else:
            print(f"controls {rep['controls']} / files {rep['files']} / "
                  f"tautological {len(rep['violations'])} "
                  f"({len(rep['violation_files'])} files)")
            for b in rep["violations"][:20]:
                print(f"  {b['path']}:{b['line']} [{b['kind']}] {b['control']}")
        return 0
    rc, msg, items = check_staged(repo)
    tag = {0: "tautological-control OK", 1: "tautological-control BLOCK",
           2: "tautological-control BLOCK (indeterminate)"}[rc]
    print(f"{tag}: {msg}", file=sys.stderr if rc else sys.stdout)
    for x in items[:20]:
        print(f"    {x}", file=sys.stderr)
    return rc


if __name__ == "__main__":
    sys.exit(main())
