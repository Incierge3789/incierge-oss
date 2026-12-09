# SPDX-License-Identifier: Apache-2.0
# -*- coding: utf-8 -*-
"""Falsification Probe: does a test or checker have any way to fail?

A check that cannot fail measures nothing. This module asks that question two ways, standard library only.

``static``  reads Python test / checker files and reports checks that are not falsifiable by construction:

* ``assert_constant``        an assert (or ``assertTrue`` / ``assertFalse``) of a constant that decides it in advance
* ``assert_or_true``         ``assert x or True``: the right operand settles the result
* ``tautological_compare``   ``x == x`` (or two equal constants): the comparison cannot differ
* ``constant_judge``         a judge function (``check_*`` / ``verify_*`` / ``is_*`` ...) whose every return is the same constant
* ``except_returns_pass``    a bare ``except:`` / ``except Exception:`` that answers pass
* ``test_without_assertion`` a ``test_*`` function with no assert, raise, ``raises`` or ``assert*`` / ``check*`` call
* ``empty_judgement``        a scan result (glob, listdir, splitlines ...) whose emptiness is declared a pass, in a function
  with no unreadable branch: "scanned nothing" and "could not scan" look the same

``mutate``  is a Mutation run. It makes a bounded, deterministic set of mutants of the decision points of one target file
(comparison flips, negated conditions, ``return`` replaced by a constant, ``and`` / ``or`` swapped), applies each in an
isolated copy (a throw-away git worktree inside a git repository, otherwise a temporary copy) and runs the given test
command. A mutant the test run notices is killed; a mutant it does not notice survived, which names a decision no test
depends on. The caller's working tree is never modified.

Exit contract (``incierge falsify``): 0 = pass (no findings / every mutant killed), 1 = fail (findings / a mutant survived),
2 = unmeasurable (nothing parseable, zero items scanned, baseline failing, no mutable site, cannot run). Zero items scanned
is never rc 0.
"""
from __future__ import annotations

import ast
import json
import os
import random
import re
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
from typing import Any, Dict, Iterator, List, Optional, Sequence, Tuple

auto_publish = False   # nothing here publishes or sends anything

RULES = ("assert_constant", "assert_or_true", "tautological_compare", "constant_judge", "except_returns_pass",
         "test_without_assertion", "empty_judgement")
MAX_FILES = 2000
MAX_FILE_BYTES = 2 * 1024 * 1024
MAX_FINDINGS_SHOWN = 200
MAX_MUTANTS_LIMIT = 500
MAX_COPY_BYTES = 256 * 1024 * 1024
DEFAULT_MAX_MUTANTS = 20
DEFAULT_TIMEOUT_S = 120.0
_SKIP_DIRS = {"__pycache__", "node_modules", "venv", "env", "site-packages"}


class FalsifyUnmeasurable(Exception):
    """The probe could not run (input unreadable, nothing to scan, baseline failing): rc 2, never a pass."""


# ================================================================ static

_JUDGE_NAME = re.compile(
    r"^_*(?:check|verify|judge|validate|gate|probe|passes|pass_|evaluate|assess|measure|is_|has_|can_|allowed|ok$)"
    r"|(?:_ok|_passes|_valid|_allowed)$")
_ASSERT_CALLS = ("asserttrue", "assertfalse", "assert_")
_EQ_CALLS = ("assertequal", "assertequals", "assertis", "assertgreaterequal", "assertlessequal")
_SCAN_CALLS = {"glob", "rglob", "iglob", "listdir", "scandir", "iterdir", "walk", "splitlines", "readlines", "findall",
               "finditer"}
_WRAPPERS = {"sorted", "list", "tuple", "set", "frozenset", "reversed", "filter"}
_PASS_STRINGS = {"pass", "ok", "passed"}
_UNMEASURABLE_WORDS = ("unmeasurable", "unreadable", "cannot", "could not", "error")


def _own(scope: ast.AST) -> Iterator[ast.AST]:
    """Nodes of ``scope`` itself: nested function bodies are other scopes and are not entered."""
    stack = list(reversed(list(ast.iter_child_nodes(scope))))
    while stack:
        n = stack.pop()
        yield n
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            continue
        stack.extend(reversed(list(ast.iter_child_nodes(n))))


def _call_name(call: ast.Call) -> str:
    f = call.func
    if isinstance(f, ast.Attribute):
        return f.attr
    if isinstance(f, ast.Name):
        return f.id
    return ""


def _always_true(e: ast.AST) -> bool:
    if isinstance(e, ast.Constant):
        return bool(e.value)
    if isinstance(e, (ast.Tuple, ast.List, ast.Set)):
        return len(e.elts) > 0
    if isinstance(e, ast.Dict):
        return len(e.keys) > 0
    return False


def _always_false(e: ast.AST) -> bool:
    return isinstance(e, ast.Constant) and not e.value


def _has_call(e: ast.AST) -> bool:
    return any(isinstance(n, (ast.Call, ast.Await, ast.Yield, ast.YieldFrom, ast.NamedExpr)) for n in ast.walk(e))


_CONST_OPS = {ast.Eq: lambda a, b: a == b, ast.NotEq: lambda a, b: a != b, ast.Lt: lambda a, b: a < b,
              ast.LtE: lambda a, b: a <= b, ast.Gt: lambda a, b: a > b, ast.GtE: lambda a, b: a >= b,
              ast.Is: lambda a, b: a is b, ast.IsNot: lambda a, b: a is not b}


def _tautology(e: ast.Compare) -> bool:
    if len(e.ops) != 1:
        return False
    left, right, op = e.left, e.comparators[0], e.ops[0]
    if isinstance(left, ast.Constant) and isinstance(right, ast.Constant):
        fn = _CONST_OPS.get(type(op))
        try:
            return bool(fn and fn(left.value, right.value))
        except TypeError:
            return False
    if isinstance(op, (ast.Eq, ast.Is, ast.LtE, ast.GtE)) and not _has_call(left):
        return ast.dump(left) == ast.dump(right)
    return False


def _judge_expr(e: ast.AST, negated: bool = False) -> Optional[Tuple[str, str]]:
    """The rule an expression that is judged (asserted) breaks, if any."""
    if negated:
        return ("assert_constant", "assertFalse of a constant that is always false") if _always_false(e) else None
    if _always_true(e):
        return "assert_constant", "assert of a constant that is always true"
    if isinstance(e, ast.BoolOp) and isinstance(e.op, ast.Or) and any(_always_true(v) for v in e.values):
        return "assert_or_true", "'or <always true>' settles the assert"
    if isinstance(e, ast.Compare) and _tautology(e):
        return "tautological_compare", "the comparison cannot differ"
    return None


def _is_pass_const(v: Optional[ast.AST]) -> bool:
    if not isinstance(v, ast.Constant):
        return False
    if v.value is True:
        return True
    if isinstance(v.value, int) and not isinstance(v.value, bool) and v.value == 0:
        return True
    return isinstance(v.value, str) and v.value.lower() in _PASS_STRINGS


def _exit_const(call: ast.Call) -> Optional[Any]:
    """The constant argument of ``sys.exit(c)`` / ``exit(c)`` / ``quit(c)``, or a marker when it has none."""
    if _call_name(call) not in ("exit", "quit", "_exit"):
        return None
    if call.args and isinstance(call.args[0], ast.Constant):
        return call.args[0].value
    return None


def _scan_expr(e: Optional[ast.AST], scans: set) -> bool:
    if e is None:
        return False
    if isinstance(e, ast.Name):
        return e.id in scans
    if isinstance(e, ast.Call):
        n = _call_name(e)
        if n in _SCAN_CALLS:
            return True
        if n in _WRAPPERS:
            return any(_scan_expr(a, scans) for a in e.args)
        return False
    if isinstance(e, (ast.ListComp, ast.SetComp, ast.GeneratorExp)):
        return any(_scan_expr(g.iter, scans) for g in e.generators)
    return False


def _empty_test(t: ast.AST, scans: set) -> bool:
    """``not X`` / ``len(X) == 0`` / ``len(X) < 1`` / ``X == []`` for a scan result X."""
    def is_scan_name(n: ast.AST) -> bool:
        return isinstance(n, ast.Name) and n.id in scans

    if isinstance(t, ast.UnaryOp) and isinstance(t.op, ast.Not):
        o = t.operand
        if is_scan_name(o):
            return True
        return isinstance(o, ast.Call) and _call_name(o) == "len" and len(o.args) == 1 and is_scan_name(o.args[0])
    if isinstance(t, ast.Compare) and len(t.ops) == 1:
        l, r, op = t.left, t.comparators[0], t.ops[0]
        if isinstance(l, ast.Call) and _call_name(l) == "len" and len(l.args) == 1 and is_scan_name(l.args[0]) \
                and isinstance(r, ast.Constant) and isinstance(r.value, int):
            return (isinstance(op, (ast.Eq, ast.LtE)) and r.value == 0) or (isinstance(op, ast.Lt) and r.value == 1)
        if is_scan_name(l) and isinstance(op, ast.Eq) and isinstance(r, (ast.List, ast.Tuple)) and not r.elts:
            return True
    return False


def _scope_has_unmeasurable_branch(nodes: Sequence[ast.AST]) -> bool:
    for n in nodes:
        if isinstance(n, ast.Raise):
            return True
        if isinstance(n, ast.Return) and isinstance(n.value, ast.Constant):
            v = n.value.value
            if (isinstance(v, int) and not isinstance(v, bool) and v == 2) or \
                    (isinstance(v, str) and any(w in v.lower() for w in _UNMEASURABLE_WORDS)):
                return True
        if isinstance(n, ast.Call) and _exit_const(n) == 2:
            return True
    return False


def _passes_on_empty(stmts: Sequence[ast.stmt]) -> bool:
    for s in stmts:
        if isinstance(s, ast.Return) and _is_pass_const(s.value):
            return True
        if isinstance(s, ast.Expr) and isinstance(s.value, ast.Call):
            c = _exit_const(s.value)
            if c is not None and (c == 0 or c is True):
                return True
    return False


def _empty_judgement(nodes: Sequence[ast.AST]) -> List[ast.AST]:
    """Places where emptiness of a scan result is declared a pass (and the scope has no unmeasurable branch)."""
    scans: set = set()
    for n in nodes:
        if isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name) \
                and _scan_expr(n.value, scans):
            scans.add(n.targets[0].id)
        elif isinstance(n, ast.AnnAssign) and isinstance(n.target, ast.Name) and _scan_expr(n.value, scans):
            scans.add(n.target.id)
    if not scans or _scope_has_unmeasurable_branch(nodes):
        return []
    hits: List[ast.AST] = []
    for n in nodes:
        if isinstance(n, ast.If) and _empty_test(n.test, scans) and _passes_on_empty(n.body):
            hits.append(n)
        elif isinstance(n, ast.Return) and n.value is not None and _empty_test(n.value, scans):
            hits.append(n)
    return hits


def _is_assertion_ish(n: ast.AST) -> bool:
    if isinstance(n, (ast.Assert, ast.Raise)):
        return True
    if isinstance(n, ast.Call):
        name = _call_name(n).lower().lstrip("_")
        return name.startswith(("assert", "fail", "verify", "check", "expect", "ensure", "must")) or name in ("raises", "warns")
    return False


def _asserting_helpers(tree: ast.AST) -> set:
    """Names of functions in the file that judge (directly, or by calling one that does): a test that delegates to them asserts."""
    owned = {}
    for n in ast.walk(tree):
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
            own = list(_own(n))
            owned.setdefault(n.name, []).append(own)
    names: set = set()
    changed = True
    while changed:
        changed = False
        for name, bodies in owned.items():
            if name in names:
                continue
            if any(_is_assertion_ish(x) or (isinstance(x, ast.Call) and _call_name(x) in names) for b in bodies for x in b):
                names.add(name)
                changed = True
    return names


def _function_findings(fn: ast.AST, helpers: set) -> List[Tuple[str, int, str]]:
    out: List[Tuple[str, int, str]] = []
    nodes = list(_own(fn))
    name = fn.name  # type: ignore[attr-defined]
    if name.startswith("test") and not any(
            _is_assertion_ish(n) or (isinstance(n, ast.Call) and _call_name(n) in helpers) for n in nodes):
        out.append(("test_without_assertion", fn.lineno, "test function '%s' has no assert, raise or assert* call" % name))
    if _JUDGE_NAME.search(name):
        rets = [n for n in nodes if isinstance(n, ast.Return)]
        has_exit = any(isinstance(n, (ast.Raise, ast.Assert, ast.Yield, ast.YieldFrom)) or
                       (isinstance(n, ast.Call) and _exit_const(n) is not None) for n in nodes)
        if rets and not has_exit and all(isinstance(r.value, ast.Constant) and r.value.value is not None for r in rets):
            vals = {(type(r.value.value).__name__, r.value.value) for r in rets}  # type: ignore[union-attr]
            if len(vals) == 1:
                out.append(("constant_judge", fn.lineno, "judge '%s' returns the same constant on every path" % name))
    return out


def _tree_findings(tree: ast.AST) -> Tuple[List[Tuple[str, int, str]], int]:
    out: List[Tuple[str, int, str]] = []
    units = 0
    scopes: List[ast.AST] = [tree]
    helpers = _asserting_helpers(tree)
    for n in ast.walk(tree):
        if isinstance(n, ast.Assert):
            units += 1
            hit = _judge_expr(n.test)
            if hit:
                out.append((hit[0], n.lineno, hit[1]))
        elif isinstance(n, ast.Call):
            cn = _call_name(n).lower()
            if cn == "asserttrue" and n.args:
                units += 1
                hit = _judge_expr(n.args[0])
                if hit:
                    out.append((hit[0], n.lineno, hit[1].replace("assert of", "assertTrue of")))
            elif cn == "assertfalse" and n.args:
                units += 1
                hit = _judge_expr(n.args[0], negated=True)
                if hit:
                    out.append((hit[0], n.lineno, hit[1]))
            elif cn in _EQ_CALLS and len(n.args) >= 2:
                units += 1
                a, b = n.args[0], n.args[1]
                if not _has_call(a) and ast.dump(a) == ast.dump(b):
                    out.append(("tautological_compare", n.lineno, "%s of two equal expressions" % _call_name(n)))
        elif isinstance(n, ast.ExceptHandler):
            broad = n.type is None or (isinstance(n.type, ast.Name) and n.type.id in ("Exception", "BaseException"))
            if broad and any(isinstance(s, ast.Return) and _is_pass_const(s.value) for s in n.body):
                out.append(("except_returns_pass", n.lineno, "a broad except answers pass"))
        elif isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
            units += 1
            scopes.append(n)
            out.extend(_function_findings(n, helpers))
    for scope in scopes:
        for h in _empty_judgement(list(_own(scope))):
            out.append(("empty_judgement", h.lineno, "an empty scan result is declared a pass; no unreadable branch"))
    return out, units


def _py_files(path: str) -> List[str]:
    if os.path.isfile(path):
        return [path]
    out: List[str] = []
    for dirpath, dirnames, filenames in os.walk(path):
        dirnames[:] = sorted(d for d in dirnames if not d.startswith(".") and d not in _SKIP_DIRS)
        for f in sorted(filenames):
            if f.endswith(".py"):
                out.append(os.path.join(dirpath, f))
                if len(out) > MAX_FILES:
                    return out
    return out


def _rel(p: str, base: str) -> str:
    try:
        r = os.path.relpath(p, base if os.path.isdir(base) else os.path.dirname(base) or ".")
    except ValueError:
        r = p
    return r.replace(os.sep, "/") if not r.startswith("..") else p.replace(os.sep, "/")


def static_check(path: str) -> Dict[str, Any]:
    """Scan a Python file or directory. Never raises: an unreadable input is an rc 2 document."""
    doc: Dict[str, Any] = {"action": "static", "path": str(path), "rc": 2, "result": "unmeasurable", "files_scanned": 0,
                           "units": 0, "unparseable": [], "findings": [], "finding_count": 0, "why": ""}
    if not path or not os.path.exists(path):
        doc["why"] = "path does not exist"
        return doc
    files = _py_files(path)
    if not files:
        doc["why"] = "no Python files under the path (0 files scanned)"
        return doc
    if len(files) > MAX_FILES:
        doc["why"] = "more than %d Python files: narrow the path" % MAX_FILES
        return doc
    findings: List[Dict[str, Any]] = []
    for fp in files:
        rel = _rel(fp, path)
        try:
            if os.path.getsize(fp) > MAX_FILE_BYTES:
                doc["unparseable"].append(rel + " (too large)")
                continue
            with open(fp, "r", encoding="utf-8") as fh:
                src = fh.read()
            tree = ast.parse(src, filename=rel)
            found, units = _tree_findings(tree)
        except (OSError, UnicodeDecodeError, SyntaxError, ValueError, RecursionError, MemoryError) as exc:
            doc["unparseable"].append("%s (%s)" % (rel, type(exc).__name__))
            continue
        doc["files_scanned"] += 1
        doc["units"] += units
        for rule, line, text in found:
            findings.append({"rule": rule, "file": rel, "line": line, "text": text})
    findings.sort(key=lambda f: (f["file"], f["line"], f["rule"]))
    doc["finding_count"] = len(findings)
    doc["findings"] = findings[:MAX_FINDINGS_SHOWN]
    if findings:
        doc["rc"], doc["result"] = 1, "fail"
        doc["why"] = "%d non-falsifiable check(s)" % len(findings)
    elif doc["files_scanned"] == 0:
        doc["why"] = "no file could be parsed (0 files scanned)"
    elif doc["unparseable"]:
        doc["why"] = "%d file(s) could not be read or parsed; the rest have no findings" % len(doc["unparseable"])
    elif doc["units"] == 0:
        doc["why"] = "the files hold no assert and no function: 0 checks scanned"
    else:
        doc["rc"], doc["result"] = 0, "pass"
        doc["why"] = "%d file(s), %d check(s) scanned, no finding" % (doc["files_scanned"], doc["units"])
    return doc


# ================================================================ mutate

_FLIP = {ast.Eq: ast.NotEq, ast.NotEq: ast.Eq, ast.Lt: ast.GtE, ast.GtE: ast.Lt, ast.Gt: ast.LtE, ast.LtE: ast.Gt,
         ast.Is: ast.IsNot, ast.IsNot: ast.Is, ast.In: ast.NotIn, ast.NotIn: ast.In}
_RET_VARIANTS = (True, False, 0, 1)


def _is_main_guard(t: ast.AST) -> bool:
    return isinstance(t, ast.Compare) and isinstance(t.left, ast.Name) and t.left.id == "__name__"


def _same_const(node: Optional[ast.AST], v: Any) -> bool:
    return isinstance(node, ast.Constant) and type(node.value) is type(v) and node.value == v


def _sites(tree: ast.AST) -> List[Tuple[int, int, int, str, str, str]]:
    """(line, col, node_index, kind, variant, label) for each mutable decision point, in a stable order."""
    nodes = list(ast.walk(tree))
    sites: List[Tuple[int, int, int, str, str, str]] = []
    rets: set = set()
    for n in nodes:
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name != "__init__":
            body = list(_own(n))
            if any(isinstance(x, (ast.Yield, ast.YieldFrom)) for x in body):
                continue
            rets.update(id(x) for x in body if isinstance(x, ast.Return) and x.value is not None)
    for i, n in enumerate(nodes):
        line, col = getattr(n, "lineno", 0), getattr(n, "col_offset", 0)
        if isinstance(n, ast.Compare) and not _is_main_guard(n) and type(n.ops[0]) in _FLIP:
            to = _FLIP[type(n.ops[0])]
            sites.append((line, col, i, "cmp_flip", "", "flip %s to %s" % (type(n.ops[0]).__name__, to.__name__)))
        elif isinstance(n, (ast.If, ast.IfExp, ast.While)) and not _is_main_guard(n.test) \
                and not isinstance(n.test, ast.Constant):
            sites.append((line, col, i, "negate_condition", "", "negate the condition"))
        elif isinstance(n, ast.BoolOp):
            to = "Or" if isinstance(n.op, ast.And) else "And"
            sites.append((line, col, i, "boolop_swap", "", "swap %s to %s" % (type(n.op).__name__, to)))
        elif isinstance(n, ast.Return) and id(n) in rets:
            for v in _RET_VARIANTS:
                if not _same_const(n.value, v):
                    sites.append((line, col, i, "return_const", repr(v), "return %r" % (v,)))
    sites.sort(key=lambda s: (s[0], s[1], s[3], s[4]))
    return sites


def _apply(src: str, node_index: int, kind: str, variant: str) -> str:
    tree = ast.parse(src)
    node = list(ast.walk(tree))[node_index]
    if kind == "cmp_flip":
        node.ops[0] = _FLIP[type(node.ops[0])]()  # type: ignore[attr-defined]
    elif kind == "negate_condition":
        node.test = ast.UnaryOp(op=ast.Not(), operand=node.test)  # type: ignore[attr-defined]
    elif kind == "boolop_swap":
        node.op = ast.Or() if isinstance(node.op, ast.And) else ast.And()  # type: ignore[attr-defined]
    elif kind == "return_const":
        node.value = ast.Constant(value={"True": True, "False": False, "0": 0, "1": 1}[variant])  # type: ignore[attr-defined]
    else:
        raise ValueError("unknown mutation %r" % kind)
    ast.fix_missing_locations(tree)
    return ast.unparse(tree) + "\n"


def _select(sites: list, max_mutants: int, seed: int) -> list:
    if len(sites) <= max_mutants:
        return sites
    pick = sorted(random.Random(seed).sample(range(len(sites)), max_mutants))
    return [sites[i] for i in pick]


# ---- subprocess handling (no POSIX-only calls without a guard)

def _kill_tree(proc: "subprocess.Popen[Any]") -> None:
    try:
        if os.name == "nt":
            subprocess.run(["taskkill", "/F", "/T", "/PID", str(proc.pid)], stdin=subprocess.DEVNULL,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30)
        elif hasattr(os, "killpg"):
            os.killpg(proc.pid, signal.SIGKILL)
    except (OSError, subprocess.SubprocessError):
        pass
    try:
        proc.kill()
    except OSError:
        pass


def _run(argv: List[str], cwd: str, env: Dict[str, str], timeout: float) -> Tuple[str, int]:
    """('ok', exit code) | ('timeout', -1) | ('oserror', -1). The process tree is killed on timeout and on interrupt."""
    kw: Dict[str, Any] = {}
    if os.name == "nt":
        kw["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    else:
        kw["start_new_session"] = True
    try:
        proc = subprocess.Popen(argv, cwd=cwd, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, **kw)
    except (OSError, ValueError):
        return "oserror", -1
    try:
        return "ok", proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        _kill_tree(proc)
        proc.wait()
        return "timeout", -1
    except BaseException:
        _kill_tree(proc)
        proc.wait()
        raise


def _argv(test: str) -> List[str]:
    try:
        parts = shlex.split(test, posix=(os.name != "nt"))
    except ValueError as exc:
        raise FalsifyUnmeasurable("the test command cannot be parsed (%s)" % exc)
    if os.name == "nt":
        parts = [p[1:-1] if len(p) >= 2 and p[0] == p[-1] and p[0] in "\"'" else p for p in parts]
    if not parts:
        raise FalsifyUnmeasurable("the test command is empty")
    if parts[0] in ("python", "python3") and shutil.which(parts[0]) is None:
        parts[0] = sys.executable
    return parts


# ---- isolated workspace

def _git(root: str, *args: str, timeout: float = 120.0) -> "subprocess.CompletedProcess[bytes]":
    return subprocess.run(["git", "-C", root] + list(args), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, timeout=timeout)


def _git_root(start: str) -> Optional[str]:
    try:
        cp = _git(start, "rev-parse", "--show-toplevel", timeout=30)
    except (OSError, subprocess.SubprocessError):
        return None
    out = cp.stdout.decode("utf-8", "replace").strip()
    return os.path.realpath(out) if cp.returncode == 0 and out else None


def _project_root(target: str) -> str:
    d = os.path.dirname(target)
    cur = d
    while True:
        if any(os.path.exists(os.path.join(cur, m)) for m in ("pyproject.toml", "setup.py", "setup.cfg", ".git")):
            return cur
        parent = os.path.dirname(cur)
        if parent == cur:
            return d
        cur = parent


def _rmtree(path: str) -> None:
    def fix(func, p, _exc):  # read-only files (git objects on Windows)
        try:
            os.chmod(p, stat.S_IWRITE)
            func(p)
        except OSError:
            pass
    shutil.rmtree(path, onerror=fix)


class _Workspace:
    """A throw-away copy of the project the target lives in. Always cleaned up (also on interrupt)."""

    def __init__(self, target: str) -> None:
        self.target = os.path.realpath(target)
        self.tmp = ""
        self.root = ""
        self.kind = ""
        self.git_root: Optional[str] = None
        self.wt = ""

    def __enter__(self) -> "_Workspace":
        self.tmp = tempfile.mkdtemp(prefix="incierge-falsify-")
        try:
            self.git_root = _git_root(os.path.dirname(self.target))
            if self.git_root and self._worktree():
                self.kind = "worktree"
            else:
                self._copy()
                self.kind = "copy"
        except BaseException:
            self.__exit__(None, None, None)
            raise
        return self

    def _worktree(self) -> bool:
        wt = os.path.join(self.tmp, "wt")
        try:
            cp = _git(self.git_root or "", "worktree", "add", "--detach", "--quiet", wt, "HEAD")
        except (OSError, subprocess.SubprocessError):
            return False
        if cp.returncode != 0:
            return False
        self.wt = wt
        self.root = wt
        # the run sees the caller's uncommitted state: modified and untracked files are copied in, deleted ones removed
        try:
            dirty = _git(self.git_root or "", "ls-files", "-m", "-o", "--exclude-standard", "-z").stdout
            gone = _git(self.git_root or "", "ls-files", "-d", "-z").stdout
        except (OSError, subprocess.SubprocessError):
            raise FalsifyUnmeasurable("cannot read the working tree state")
        for raw in gone.split(b"\0"):
            if raw:
                try:
                    os.remove(os.path.join(wt, raw.decode("utf-8", "replace")))
                except OSError:
                    pass
        rels = [r.decode("utf-8", "replace") for r in dirty.split(b"\0") if r]
        rels.append(os.path.relpath(self.target, self.git_root))
        for rel in rels:
            src, dst = os.path.join(self.git_root or "", rel), os.path.join(wt, rel)
            if os.path.isfile(src) or os.path.islink(src):
                os.makedirs(os.path.dirname(dst), exist_ok=True)
                try:
                    shutil.copy2(src, dst, follow_symlinks=False)
                except OSError:
                    pass
        return True

    def _copy(self) -> None:
        src_root = _project_root(self.target)
        total = 0
        for dp, dn, fn in os.walk(src_root):
            dn[:] = [d for d in dn if d not in (".git", "__pycache__", "node_modules", ".venv", "venv")]
            for f in fn:
                try:
                    total += os.path.getsize(os.path.join(dp, f))
                except OSError:
                    pass
            if total > MAX_COPY_BYTES:
                raise FalsifyUnmeasurable("the project to copy is larger than %d MiB" % (MAX_COPY_BYTES >> 20))
        dst = os.path.join(self.tmp, "copy")
        shutil.copytree(src_root, dst, symlinks=True,
                        ignore=shutil.ignore_patterns(".git", "__pycache__", "node_modules", ".venv", "venv"))
        self.root = dst
        self.git_root = src_root

    def rel_target(self) -> str:
        return os.path.relpath(self.target, self.git_root)

    def cwd(self) -> str:
        here = os.path.realpath(os.getcwd())
        base = self.git_root or ""
        if here == base or here.startswith(base + os.sep):
            cand = os.path.join(self.root, os.path.relpath(here, base))
            if os.path.isdir(cand):
                return cand
        return self.root

    def env(self) -> Dict[str, str]:
        env = dict(os.environ)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        paths = [p for p in (os.path.join(self.root, "src"), self.root) if os.path.isdir(p)]
        if env.get("PYTHONPATH"):
            paths.append(env["PYTHONPATH"])
        env["PYTHONPATH"] = os.pathsep.join(paths)
        return env

    def __exit__(self, *exc: Any) -> None:
        if self.wt and self.git_root:
            try:
                _git(self.git_root, "worktree", "remove", "--force", self.wt, timeout=60)
            except (OSError, subprocess.SubprocessError):
                pass
        if self.tmp:
            if os.path.isdir(self.tmp):
                _rmtree(self.tmp)
        if self.wt and self.git_root:
            try:
                _git(self.git_root, "worktree", "prune", timeout=60)
            except (OSError, subprocess.SubprocessError):
                pass


class _Terminate:
    """SIGTERM becomes KeyboardInterrupt for the run, so the workspace is cleaned up on that path too."""

    def __enter__(self) -> "_Terminate":
        self.old = None
        try:
            self.old = signal.signal(signal.SIGTERM, self._raise)
        except (ValueError, OSError, AttributeError):
            self.old = None
        return self

    @staticmethod
    def _raise(signum: int, frame: Any) -> None:
        raise KeyboardInterrupt()

    def __exit__(self, *exc: Any) -> None:
        if self.old is not None:
            try:
                signal.signal(signal.SIGTERM, self.old)
            except (ValueError, OSError):
                pass


def _unmeasurable(doc: Dict[str, Any], why: str) -> Dict[str, Any]:
    doc.update(rc=2, result="unmeasurable", why=why)
    return doc


def mutate_check(target: str, test: str, max_mutants: int = DEFAULT_MAX_MUTANTS, seed: int = 0,
                 timeout: float = DEFAULT_TIMEOUT_S) -> Dict[str, Any]:
    """Run the Mutation run. Never modifies the caller's tree. Returns an rc document (0 / 1 / 2)."""
    doc: Dict[str, Any] = {"action": "mutate", "target": str(target), "test": str(test), "max_mutants": max_mutants,
                           "seed": seed, "rc": 2, "result": "unmeasurable", "isolation": "", "baseline": "not run",
                           "total": 0, "killed": 0, "survived": 0, "errors": 0, "mutants": [], "survivors": [], "why": ""}
    try:
        if not isinstance(max_mutants, int) or isinstance(max_mutants, bool) or not 1 <= max_mutants <= MAX_MUTANTS_LIMIT:
            raise FalsifyUnmeasurable("--max-mutants must be between 1 and %d" % MAX_MUTANTS_LIMIT)
        if not timeout or timeout <= 0:
            raise FalsifyUnmeasurable("--timeout must be positive")
        if not target or not os.path.isfile(target):
            raise FalsifyUnmeasurable("the target is not a file")
        argv = _argv(test)
        try:
            with open(target, "r", encoding="utf-8") as fh:
                src = fh.read()
            sites = _sites(ast.parse(src))
        except (OSError, UnicodeDecodeError, SyntaxError, ValueError, RecursionError, MemoryError) as exc:
            raise FalsifyUnmeasurable("the target cannot be read as Python (%s)" % type(exc).__name__)
        if not sites:
            raise FalsifyUnmeasurable("no mutable site in the target (0 mutants)")
        chosen = _select(sites, max_mutants, seed)
        with _Terminate(), _Workspace(target) as ws:
            doc["isolation"] = ws.kind
            dest = os.path.join(ws.root, ws.rel_target())
            cwd, env = ws.cwd(), ws.env()
            how, code = _run(argv, cwd, env, timeout)
            if how != "ok":
                raise FalsifyUnmeasurable("the baseline run could not complete (%s)" % how)
            if code != 0:
                doc["baseline"] = "fail (exit %d)" % code
                raise FalsifyUnmeasurable("the baseline fails (exit %d): a failing baseline kills every mutant" % code)
            doc["baseline"] = "pass"
            cache = os.path.join(os.path.dirname(dest), "__pycache__")
            for n, (line, col, idx, kind, variant, label) in enumerate(chosen, 1):
                row: Dict[str, Any] = {"id": n, "line": line, "op": kind, "detail": label}
                try:
                    mutated = _apply(src, idx, kind, variant)
                    with open(dest, "w", encoding="utf-8", newline="\n") as fh:
                        fh.write(mutated)
                    if os.path.isdir(cache):
                        shutil.rmtree(cache, ignore_errors=True)
                    how, code = _run(argv, cwd, env, timeout)
                except (OSError, ValueError, SyntaxError, RecursionError, MemoryError, KeyError):
                    how, code = "oserror", -1
                if how == "oserror":
                    row["status"] = "error"
                elif how == "timeout":
                    row["status"], row["note"] = "killed", "timeout"
                else:
                    row["status"] = "survived" if code == 0 else "killed"
                doc["mutants"].append(row)
    except FalsifyUnmeasurable as exc:
        return _unmeasurable(doc, str(exc))
    except KeyboardInterrupt:
        return _unmeasurable(doc, "interrupted; the isolated copy was removed")
    doc["total"] = len(doc["mutants"])
    for status, key in (("killed", "killed"), ("survived", "survived"), ("error", "errors")):
        doc[key] = sum(1 for m in doc["mutants"] if m["status"] == status)
    tname = os.path.basename(target)
    doc["survivors"] = ["%s:%d %s" % (tname, m["line"], m["op"]) for m in doc["mutants"] if m["status"] == "survived"]
    if doc["total"] == 0:
        return _unmeasurable(doc, "0 mutants were run")
    if doc["survived"]:
        doc.update(rc=1, result="fail", why="%d of %d mutants survived" % (doc["survived"], doc["total"]))
    elif doc["errors"]:
        doc.update(rc=2, result="unmeasurable", why="%d mutant run(s) could not be started" % doc["errors"])
    else:
        doc.update(rc=0, result="pass", why="all %d mutants were killed" % doc["total"])
    return doc


# ================================================================ output

def _fit_repro(full: str, short: str) -> str:
    from incierge.prescription import MAX_REPRO
    return full if len(full) <= MAX_REPRO else short


def to_prescription(doc: Dict[str, Any]) -> Dict[str, Any]:
    """The compact six-key result of a ``falsify`` document (bounded; built from structure, never from raw text)."""
    from incierge.prescription import make

    rc = int(doc.get("rc", 2))
    result = doc.get("result") if doc.get("result") in ("pass", "fail", "unmeasurable") else "unmeasurable"
    if (result, rc) not in (("pass", 0), ("fail", 1), ("unmeasurable", 2)):
        result, rc = "unmeasurable", 2   # an unreadable verdict is never a pass
    q = shlex.quote
    if doc.get("action") == "mutate":
        check, paths = "falsify.mutate", [doc.get("target")]
        repro = _fit_repro("incierge falsify mutate --target %s --test %s --max-mutants %s --seed %s" % (
            q(str(doc.get("target"))), q(str(doc.get("test"))), doc.get("max_mutants"), doc.get("seed")),
            "incierge falsify mutate --target '<the path in changed_paths>' --test '<your test command>'")
        if result == "fail":
            step = "make a test fail for the first survivor (%s), then re-run the repro" % (doc.get("survivors") or ["?"])[0]
        elif result == "unmeasurable":
            step = "make the run measurable (%s), then re-run the repro" % (doc.get("why") or "see failed_check")
        else:
            step = "none: every mutant was killed"
    else:
        check = "falsify.static"
        paths = sorted({f["file"] for f in doc.get("findings") or []}) or [doc.get("path")]
        base = str(doc.get("path"))
        paths = [(p if base.endswith(".py") else os.path.join(base, p)).replace(os.sep, "/") for p in paths]
        repro = _fit_repro("incierge falsify static --path %s" % q(base),
                           "incierge falsify static --path '<the path in changed_paths>'")
        first = (doc.get("findings") or [{}])[0]
        if result == "fail":
            step = "make the %s check at %s:%s falsifiable, then re-run the repro" % (
                first.get("rule"), first.get("file"), first.get("line"))
        elif result == "unmeasurable":
            step = "make the path readable Python with checks in it (%s), then re-run" % (doc.get("why") or "see failed_check")
        else:
            step = "none: no non-falsifiable check in %d file(s)" % int(doc.get("files_scanned", 0))
    if result == "pass":
        return make("pass", 0, next_step=step)
    return make(result, rc, check, repro, paths, step)


def _text(doc: Dict[str, Any]) -> str:
    lines = ["falsify %s: %s: %s" % (doc.get("action"), doc.get("result"), doc.get("why"))]
    if doc.get("action") == "static":
        for f in (doc.get("findings") or [])[:50]:
            lines.append("  %s:%s %s: %s" % (f["file"], f["line"], f["rule"], f["text"]))
        for u in doc.get("unparseable") or []:
            lines.append("  unreadable: " + u)
    else:
        lines.append("  isolation=%s baseline=%s mutants=%s killed=%s survived=%s errors=%s" % (
            doc.get("isolation"), doc.get("baseline"), doc.get("total"), doc.get("killed"), doc.get("survived"),
            doc.get("errors")))
        for s in doc.get("survivors") or []:
            lines.append("  survived: " + s)
    return "\n".join(lines)


def run_cli(args: Any) -> int:
    """`incierge falsify static|mutate`. rc 0 pass, 1 fail, 2 unmeasurable."""
    if args.action == "static":
        doc = static_check(args.path or "")
        if not args.path:
            _unmeasurable(doc, "--path is required")
    else:
        if not args.target or not args.test:
            doc = _unmeasurable({"action": "mutate", "target": args.target or "", "test": args.test or "",
                                 "max_mutants": args.max_mutants, "seed": args.seed, "why": ""},
                                "--target and --test are required")
        else:
            doc = mutate_check(args.target, args.test, max_mutants=args.max_mutants, seed=args.seed,
                               timeout=args.timeout)
    if doc["rc"] == 2:
        sys.stderr.write("falsify: unmeasurable: %s\n" % doc.get("why"))
    if getattr(args, "prescription", False):
        print(json.dumps(to_prescription(doc), separators=(",", ":")))
    elif getattr(args, "json", False):
        print(json.dumps(doc, ensure_ascii=False))
    else:
        print(_text(doc))
    return int(doc["rc"])
