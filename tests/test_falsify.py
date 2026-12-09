#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""tests/test_falsify.py - the Falsification Probe (`incierge falsify static|mutate`).

Controls for every verdict path: pass (rc 0), fail (rc 1, asserted ``== 1``) and unmeasurable (rc 2, never a pass). The
static rules each have a snippet that must be found and a near-miss that must not; the mutation run is judged on real
throw-away repositories (a strong test kills every mutant, a weak one lets named mutants survive).
"""
import ast
import contextlib
import hashlib
import io
import json
import os
import pathlib
import shutil
import sys
import tempfile
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

import _gitrepo as g  # noqa: E402
from incierge import falsify  # noqa: E402
from incierge.cli import main  # noqa: E402
from incierge.guard.mcp_server import handle_guard_jsonrpc  # noqa: E402
from incierge.prescription import estimate_tokens  # noqa: E402


def run(argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = main(argv)
    return rc, out.getvalue(), err.getvalue()


class Tmp(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.dir = pathlib.Path(self._tmp.name)

    def write(self, name, text):
        p = self.dir / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8", newline="")
        return p


# ---------------------------------------------------------------- static

# name -> (the rule it must trigger, the source)
FOUND = {
    "assert_constant": ("assert_constant", "def test_a():\n    assert True\n"),
    "assert_constant_tuple": ("assert_constant", "def test_a():\n    x = 1\n    assert (x == 2, 'message')\n"),
    "assert_or_true": ("assert_or_true", "def test_a():\n    x = 1\n    assert x == 2 or True\n"),
    "tautological_compare": ("tautological_compare", "def test_a():\n    x = 1\n    assert x == x\n"),
    "tautological_constants": ("tautological_compare", "def test_a():\n    assert 1 == 1\n"),
    "constant_judge": ("constant_judge", "def check_output(x):\n    return True\n"),
    "except_bare": ("except_returns_pass",
                    "def probe(x):\n    try:\n        return len(x) > 3\n    except:\n        return True\n"),
    "except_exception_zero": ("except_returns_pass",
                              "def run():\n    try:\n        work()\n    except Exception:\n        return 0\n"),
    "test_without_assertion": ("test_without_assertion", "def test_a():\n    x = 1 + 1\n"),
    "empty_judgement_if_not": ("empty_judgement",
                               "import glob\n\ndef check(d):\n    files = glob.glob(d + '/*.py')\n    if not files:\n"
                               "        return 0\n    return scan(files)\n"),
    "empty_judgement_len": ("empty_judgement",
                            "import os\n\ndef check(d):\n    names = os.listdir(d)\n    if len(names) == 0:\n"
                            "        return True\n    return all(ok(n) for n in names)\n"),
    "empty_judgement_return": ("empty_judgement", "def check(text):\n    lines = text.splitlines()\n    return not lines\n"),
    "assert_true_call": ("assert_constant",
                         "import unittest\n\nclass T(unittest.TestCase):\n    def test_a(self):\n        self.assertTrue(True)\n"),
    "assert_equal_same": ("tautological_compare",
                          "import unittest\n\nclass T(unittest.TestCase):\n    def test_a(self):\n        x = 3\n"
                          "        self.assertEqual(x, x)\n"),
}

CLEAN = '''
import glob
import os
import pytest


def test_value():
    x = compute()
    assert x == 3
    assert x != 4 and x > 0


def test_raises():
    with pytest.raises(ValueError):
        compute(-1)


def test_delegates():
    expect_three(compute())


def expect_three(v):
    assert v == 3


def check_files(d):
    files = glob.glob(d + "/*.py")
    if not files:
        return 2
    return 0 if all(ok(f) for f in files) else 1


def verify(x):
    if x < 0:
        raise ValueError("negative")
    return True


def is_even(n):
    return n % 2 == 0


def scan(d):
    try:
        names = os.listdir(d)
    except OSError:
        return 2
    if not names:
        raise SystemExit(2)
    return 0
'''


class TestStatic(Tmp):
    def test_pass_control_clean_file_is_rc0(self):
        f = self.write("clean.py", CLEAN)
        doc = falsify.static_check(str(f))
        self.assertEqual((doc["rc"], doc["result"], doc["findings"]), (0, "pass", []))
        self.assertGreater(doc["units"], 5)
        rc, out, _ = run(["falsify", "static", "--path", str(f), "--json"])
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(out)["result"], "pass")

    def test_each_rule_is_found_rc1_with_file_and_line(self):
        for name, (rule, src) in sorted(FOUND.items()):
            with self.subTest(name):
                f = self.write(name + ".py", src)
                doc = falsify.static_check(str(f))
                self.assertEqual(doc["rc"], 1, name)
                hits = [x for x in doc["findings"] if x["rule"] == rule]
                self.assertEqual(len(hits), 1, doc["findings"])
                self.assertEqual(hits[0]["file"], f.name)
                self.assertGreaterEqual(hits[0]["line"], 1)
                self.assertTrue(hits[0]["text"])
                self.assertEqual(run(["falsify", "static", "--path", str(f)])[0], 1)

    def test_every_documented_rule_has_a_snippet_that_hits_it(self):
        self.assertEqual({rule for rule, _ in FOUND.values()}, set(falsify.RULES))

    def test_findings_are_sorted_and_the_directory_is_walked(self):
        self.write("pkg/b.py", FOUND["assert_constant"][1])
        self.write("pkg/a.py", FOUND["test_without_assertion"][1])
        self.write(".hidden/c.py", FOUND["assert_constant"][1])
        doc = falsify.static_check(str(self.dir / "pkg"))
        self.assertEqual([x["file"] for x in doc["findings"]], ["a.py", "b.py"])
        self.assertEqual(falsify.static_check(str(self.dir))["finding_count"], 2)   # the hidden directory is skipped

    def test_unmeasurable_inputs_are_rc2_never_a_pass(self):
        (self.dir / "empty_dir").mkdir()
        bad = self.write("bad.py", "def (:\n")
        binary = self.dir / "bin.py"
        binary.write_bytes(b"\xff\xfe\x00\x80")
        empty = self.write("empty.py", "")
        partial = self.write("partial/ok.py", CLEAN)
        self.write("partial/broken.py", "x = (\n")
        for label, path in (("missing", str(self.dir / "nope.py")), ("empty dir", str(self.dir / "empty_dir")),
                            ("syntax error", str(bad)), ("undecodable", str(binary)), ("empty file", str(empty)),
                            ("one file unreadable", str(partial.parent)), ("blank path", "")):
            with self.subTest(label):
                doc = falsify.static_check(path)
                self.assertEqual(doc["rc"], 2, label)
                self.assertEqual(doc["result"], "unmeasurable")
                self.assertTrue(doc["why"])
        rc, out, err = run(["falsify", "static", "--path", str(bad)])
        self.assertEqual(rc, 2)
        self.assertIn("unmeasurable", err)
        self.assertEqual(run(["falsify", "static"])[0], 2)   # --path is required
        self.assertIn("0 files scanned", falsify.static_check(str(bad))["why"])

    def test_an_unreadable_branch_exempts_an_empty_judgement(self):
        src = "import glob\n\ndef check(d):\n    files = glob.glob(d)\n    if not files:\n        return 0\n    return 1\n"
        self.assertEqual(falsify.static_check(str(self.write("a.py", src)))["rc"], 1)
        fixed = src.replace("def check(d):\n", "def check(d):\n    if not d:\n        return 2\n")
        self.assertEqual(falsify.static_check(str(self.write("b.py", fixed)))["rc"], 0)

    def test_a_judge_with_two_outcomes_is_not_constant(self):
        two = "def check(x):\n    if x:\n        return True\n    return False\n"
        self.assertEqual(falsify.static_check(str(self.write("a.py", two)))["rc"], 0)

    def test_adversarial_huge_input_keeps_the_prescription_compact(self):
        f = self.write("huge.py", "def test_x():\n" + "    assert True\n" * 20000)
        doc = falsify.static_check(str(f))
        self.assertEqual(doc["rc"], 1)
        self.assertEqual(doc["finding_count"], 20000)
        self.assertLessEqual(len(doc["findings"]), falsify.MAX_FINDINGS_SHOWN)
        rc, out, _ = run(["falsify", "static", "--path", str(f), "--prescription"])
        self.assertEqual(rc, 1)
        p = json.loads(out)
        self.assertLessEqual(estimate_tokens(p), 300)
        self.assertEqual(set(p), {"rc", "result", "failed_check", "minimal_repro", "changed_paths", "next_step"})
        self.assertEqual((p["rc"], p["result"], p["failed_check"]), (1, "fail", "falsify.static"))
        # a deeply nested expression is unmeasurable or fine, never a crash
        deep = self.write("deep.py", "x = " + "(" * 3000 + "1" + ")" * 3000 + "\n")
        self.assertIn(falsify.static_check(str(deep))["rc"], (0, 2))

    def test_prescription_pass_and_unmeasurable_forms(self):
        ok = run(["falsify", "static", "--path", str(self.write("ok.py", CLEAN)), "--prescription"])
        self.assertEqual((ok[0], json.loads(ok[1])["result"]), (0, "pass"))
        bad = run(["falsify", "static", "--path", str(self.dir / "none.py"), "--prescription"])
        p = json.loads(bad[1])
        self.assertEqual((bad[0], p["rc"], p["result"], p["failed_check"]), (2, 2, "unmeasurable", "falsify.static"))
        self.assertTrue(p["minimal_repro"].startswith("incierge falsify static --path"))


# ---------------------------------------------------------------- mutate

MOD = 'def classify(n):\n    if n < 0:\n        return "neg"\n    return "pos"\n'
STRONG = ('import mod\n'
          'assert mod.classify(-1) == "neg"\nassert mod.classify(0) == "pos"\nassert mod.classify(7) == "pos"\n')
WEAK = 'import mod\nassert mod.classify(7) == "pos"\n'


def cmd(script):
    return '"%s" %s' % (sys.executable, script)


def digest(root):
    h = hashlib.sha256()
    for p in sorted(pathlib.Path(root).rglob("*")):
        if ".git" in p.parts:
            continue
        h.update(str(p.relative_to(root)).encode())
        if p.is_file():
            h.update(p.read_bytes())
    return h.hexdigest()


def worktrees(repo):
    return [ln for ln in g.git(repo, "worktree", "list").splitlines() if ln.strip()]


class TestMutate(Tmp):
    def repo(self, test=STRONG, mod=MOD):
        r = g.make_repo({"mod.py": mod, "check_mod.py": test})
        self.addCleanup(lambda: shutil.rmtree(str(r), ignore_errors=True))
        return r

    def test_pass_control_strong_test_kills_every_mutant_rc0(self):
        r = self.repo()
        doc = falsify.mutate_check(str(r / "mod.py"), cmd("check_mod.py"))
        self.assertEqual((doc["rc"], doc["result"]), (0, "pass"), doc)
        self.assertEqual((doc["baseline"], doc["isolation"]), ("pass", "worktree"))
        self.assertEqual((doc["survived"], doc["errors"]), (0, 0))
        self.assertEqual(doc["killed"], doc["total"])
        self.assertGreaterEqual(doc["total"], 8)
        self.assertEqual({m["op"] for m in doc["mutants"]}, {"cmp_flip", "negate_condition", "return_const"})

    def test_fail_control_weak_test_leaves_named_survivors_rc1(self):
        r = self.repo(test=WEAK)
        rc, out, _ = run(["falsify", "mutate", "--target", str(r / "mod.py"), "--test", cmd("check_mod.py"), "--json"])
        self.assertEqual(rc, 1)
        doc = json.loads(out)
        self.assertEqual(doc["result"], "fail")
        self.assertGreaterEqual(doc["survived"], 1)
        self.assertLess(doc["killed"], doc["total"])
        self.assertTrue(all(s.startswith("mod.py:") for s in doc["survivors"]))
        # the weak test never reaches line 3 (`return "neg"`), so replacing that return survives
        self.assertTrue(any(s.startswith("mod.py:3 return_const") for s in doc["survivors"]), doc["survivors"])
        text = run(["falsify", "mutate", "--target", str(r / "mod.py"), "--test", cmd("check_mod.py")])[1]
        self.assertIn("survived: mod.py:3", text)

    def test_unmeasurable_controls_rc2(self):
        r = self.repo()
        t = cmd("check_mod.py")
        self.write("nomut.py", "X = 1\nY = 'a'\n")
        cases = {
            "baseline failing": (str(r / "mod.py"), cmd('-c "raise SystemExit(3)"')),
            "no mutable site": (str(self.dir / "nomut.py"), t),
            "missing target": (str(r / "gone.py"), t),
            "empty test command": (str(r / "mod.py"), "  "),
            "unrunnable command": (str(r / "mod.py"), "incierge-no-such-binary-xyz --run"),
        }
        for label, (target, test) in cases.items():
            with self.subTest(label):
                doc = falsify.mutate_check(target, test)
                self.assertEqual(doc["rc"], 2, (label, doc))
                self.assertEqual(doc["result"], "unmeasurable")
                self.assertEqual(doc["total"], 0)
        self.write("syn.py", "def (:\n")
        self.assertEqual(falsify.mutate_check(str(self.dir / "syn.py"), t)["rc"], 2)
        self.assertEqual(falsify.mutate_check(str(r / "mod.py"), t, max_mutants=0)["rc"], 2)
        self.assertEqual(run(["falsify", "mutate", "--target", str(r / "mod.py")])[0], 2)   # --test is required

    def test_baseline_timeout_is_rc2(self):
        r = self.repo()
        doc = falsify.mutate_check(str(r / "mod.py"), cmd('-c "import time; time.sleep(30)"'), timeout=1.0)
        self.assertEqual(doc["rc"], 2)
        self.assertIn("baseline", doc["why"])

    def test_the_callers_tree_is_untouched_and_everything_is_cleaned_up(self):
        r = self.repo()
        before = digest(r)
        made = []
        real = tempfile.mkdtemp

        def spy(*a, **k):
            d = real(*a, **k)
            made.append(d)
            return d

        with mock.patch("incierge.falsify.tempfile.mkdtemp", side_effect=spy):
            doc = falsify.mutate_check(str(r / "mod.py"), cmd("check_mod.py"))
        self.assertEqual(doc["rc"], 0)
        self.assertEqual(len(made), 1)
        self.assertFalse(os.path.exists(made[0]))
        self.assertEqual(digest(r), before)
        self.assertEqual(g.git(r, "status", "--porcelain"), "")
        self.assertEqual(len(worktrees(r)), 1)

    def test_interrupt_cleans_up_and_is_unmeasurable(self):
        r = self.repo()
        made = []
        real, real_run, calls = tempfile.mkdtemp, falsify._run, {"n": 0}

        def spy(*a, **k):
            d = real(*a, **k)
            made.append(d)
            return d

        def boom(*a, **k):
            calls["n"] += 1
            if calls["n"] == 3:
                raise KeyboardInterrupt()
            return real_run(*a, **k)

        with mock.patch("incierge.falsify.tempfile.mkdtemp", side_effect=spy), \
                mock.patch("incierge.falsify._run", side_effect=boom):
            doc = falsify.mutate_check(str(r / "mod.py"), cmd("check_mod.py"))
        self.assertEqual(doc["rc"], 2)
        self.assertIn("interrupted", doc["why"])
        self.assertEqual(calls["n"], 3)
        self.assertFalse(os.path.exists(made[0]))
        self.assertEqual(g.git(r, "status", "--porcelain"), "")
        self.assertEqual(len(worktrees(r)), 1)

    def test_uncommitted_state_is_what_is_tested(self):
        r = self.repo(mod='def classify(n):\n    return "broken"\n')
        (r / "mod.py").write_text(MOD, encoding="utf-8", newline="")      # fixed in the working tree, not committed
        doc = falsify.mutate_check(str(r / "mod.py"), cmd("check_mod.py"))
        self.assertEqual((doc["rc"], doc["isolation"]), (0, "worktree"), doc)
        self.assertEqual((r / "mod.py").read_text(encoding="utf-8"), MOD)

    def test_modified_untracked_and_deleted_files_are_carried_into_the_copy(self):
        probe = ('import os, mod, helper\nassert helper.VALUE == 5\nassert os.path.exists("extra.txt")\n'
                 'assert not os.path.exists("gone.txt")\nassert mod.classify(-1) == "neg"\nassert mod.classify(2) == "pos"\n')
        r = g.make_repo({"mod.py": MOD, "helper.py": "VALUE = 1\n", "gone.txt": "x\n", "check_mod.py": probe})
        self.addCleanup(lambda: shutil.rmtree(str(r), ignore_errors=True))
        (r / "helper.py").write_text("VALUE = 5\n", encoding="utf-8", newline="")     # modified, not committed
        (r / "extra.txt").write_text("new\n", encoding="utf-8", newline="")           # untracked
        (r / "gone.txt").unlink()                                          # deleted, not committed
        doc = falsify.mutate_check(str(r / "mod.py"), cmd("check_mod.py"), max_mutants=4)
        self.assertEqual((doc["rc"], doc["baseline"]), (0, "pass"), doc)
        self.assertFalse((r / "gone.txt").exists())

    def test_outside_git_a_temporary_copy_is_used(self):
        self.write("proj/mod.py", MOD)
        self.write("proj/check_mod.py", STRONG)
        doc = falsify.mutate_check(str(self.dir / "proj" / "mod.py"), cmd("check_mod.py"))
        self.assertEqual((doc["rc"], doc["isolation"]), (0, "copy"), doc)
        self.assertEqual((self.dir / "proj" / "mod.py").read_text(encoding="utf-8"), MOD)

    def test_bounded_deterministic_selection(self):
        r = self.repo()
        t = cmd("check_mod.py")
        a = falsify.mutate_check(str(r / "mod.py"), t, max_mutants=3, seed=1)
        b = falsify.mutate_check(str(r / "mod.py"), t, max_mutants=3, seed=1)
        c = falsify.mutate_check(str(r / "mod.py"), t, max_mutants=3, seed=2)
        self.assertEqual(a["total"], 3)
        self.assertEqual(a["mutants"], b["mutants"])
        self.assertNotEqual(a["mutants"], c["mutants"])
        self.assertLessEqual(falsify.mutate_check(str(r / "mod.py"), t)["total"], falsify.DEFAULT_MAX_MUTANTS)

    def test_operators_make_the_expected_mutants(self):
        src = "def f(a, b):\n    if a and b:\n        return a < b\n    return a if b else 0\n    return 0\n"
        sites = falsify._sites(ast.parse(src))
        self.assertEqual({s[3] for s in sites}, {"cmp_flip", "negate_condition", "boolop_swap", "return_const"})
        got = {}
        for line, col, idx, kind, variant, label in sites:
            out = falsify._apply(src, idx, kind, variant)
            compile(out, "m", "exec")
            got[(kind, variant, line)] = out
        self.assertIn("a >= b", got[("cmp_flip", "", 3)])
        self.assertIn("if not (a and b)", got[("negate_condition", "", 2)])
        self.assertIn("if a or b", got[("boolop_swap", "", 2)])
        self.assertIn("return False", got[("return_const", "False", 3)])
        # `return 0` is not mutated to the constant it already is; True / False / 1 are
        self.assertNotIn(("return_const", "0", 5), got)
        self.assertIn(("return_const", "1", 5), got)
        self.assertIn(("return_const", "0", 4), got)

    def test_prescription_on_fail_and_unmeasurable(self):
        r = self.repo(test=WEAK)
        rc, out, _ = run(["falsify", "mutate", "--target", str(r / "mod.py"), "--test", cmd("check_mod.py"), "--prescription"])
        p = json.loads(out)
        self.assertEqual((rc, p["rc"], p["result"], p["failed_check"]), (1, 1, "fail", "falsify.mutate"))
        self.assertLessEqual(estimate_tokens(p), 300)
        self.assertTrue(p["minimal_repro"].startswith("incierge falsify mutate --target"))
        self.assertIn("mod.py:", p["next_step"])
        self.assertEqual(len(p["changed_paths"]), 1)
        rc, out, _ = run(["falsify", "mutate", "--target", str(r / "nope.py"), "--test", "x", "--prescription"])
        p = json.loads(out)
        self.assertEqual((rc, p["result"], p["failed_check"]), (2, "unmeasurable", "falsify.mutate"))


# ---------------------------------------------------------------- schema and MCP

class TestSurface(Tmp):
    def test_schema_describes_falsify_with_the_exit_contract(self):
        rc, out, _ = run(["--schema"])
        doc = json.loads(out)
        sub = doc["x-subcommands"]["falsify"]
        self.assertEqual(sorted(sub["exit_codes"]), ["0", "1", "2"])
        self.assertIn("never a pass", sub["exit_codes"]["2"])
        inp = doc["$defs"]["falsify_input"]["properties"]
        self.assertTrue({"action", "--path", "--target", "--test", "--max-mutants", "--seed", "--prescription", "--json"} <= set(inp))
        self.assertIn("with --prescription", doc["$defs"]["falsify_output"]["x-stdout"])

    def call(self, root, args):
        req = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "incierge_falsify", "arguments": args}}
        res = handle_guard_jsonrpc(pathlib.Path(root), req)["result"]
        return res["isError"], json.loads(res["content"][0]["text"])

    def test_mcp_tool_is_listed_and_every_result_carries_the_prescription(self):
        tools = handle_guard_jsonrpc(self.dir, {"jsonrpc": "2.0", "id": 1, "method": "tools/list"})["result"]["tools"]
        t = [x for x in tools if x["name"] == "incierge_falsify"][0]
        self.assertEqual(t["inputSchema"]["required"], ["action"])
        self.write("good.py", CLEAN)
        err, body = self.call(self.dir, {"action": "static", "path": "good.py"})
        self.assertFalse(err)
        self.assertEqual(body["prescription"]["result"], "pass")
        self.write("bad.py", FOUND["assert_constant"][1])
        err, body = self.call(self.dir, {"action": "static", "path": "bad.py"})
        self.assertTrue(err)
        self.assertEqual((body["rc"], body["prescription"]["failed_check"]), (1, "falsify.static"))
        err, body = self.call(self.dir, {"action": "static", "path": "nothing.py"})
        self.assertTrue(err)
        self.assertEqual(body["prescription"]["result"], "unmeasurable")

    def test_mcp_refuses_paths_outside_the_repository_and_blocked_commands(self):
        outside = self.write("outside/x.py", FOUND["assert_constant"][1])
        root = self.dir / "repo"
        root.mkdir()
        err, body = self.call(root, {"action": "static", "path": str(outside)})
        self.assertTrue(err)
        self.assertEqual(body["rc"], 2)
        self.write("repo/mod.py", MOD)
        err, body = self.call(root, {"action": "mutate", "target": "mod.py", "test": "rm -rf /"})
        self.assertTrue(err)
        self.assertEqual(body["rc"], 2)
        self.assertEqual(body["total"] if "total" in body else 0, 0)
        err, body = self.call(root, {"action": "bogus"})
        self.assertEqual((err, body["rc"]), (True, 2))

    def test_mcp_mutate_runs_and_reports(self):
        self.write("repo/mod.py", MOD)
        self.write("repo/check_mod.py", WEAK)
        err, body = self.call(self.dir / "repo", {"action": "mutate", "target": "mod.py", "test": cmd("check_mod.py"),
                                                  "max_mutants": 4})
        self.assertTrue(err)
        self.assertEqual((body["rc"], body["prescription"]["failed_check"]), (1, "falsify.mutate"))


if __name__ == "__main__":
    unittest.main()
