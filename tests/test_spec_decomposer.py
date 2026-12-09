#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""tests/test_spec_decomposer.py - spec decomposer and the Full-Item Coverage Check.

Controls: positive control: pass (every item covered, rc 0); negative control: fail (an uncovered item, rc 1, listed by id) and unmeasurable (unreadable /
empty input, a spec with 0 items, evidence that is the spec itself: rc 2, never a pass).
"""
import contextlib
import io
import json
import pathlib
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from incierge import spec_decomposer as sd  # noqa: E402
from incierge.cli import main  # noqa: E402
from incierge.guard.mcp_server import dispatch_guard_tool  # noqa: E402
from incierge.prescription import estimate_tokens, MAX_TOKENS  # noqa: E402

SPEC = """# Widget parser

1. The parser must reject duplicate keys in `src/widget/parse.py`.
2) Output is sorted by key name.
   continued on a second line
(3) 日本語の入力でも順序を保つ

## Acceptance

- [ ] duplicate keys are rejected with exit code one
- sorted output is byte identical across runs

Run `pytest -q tests/test_widget.py` and:

```sh
$ cargo test --all
# not a command
1. a numbered line inside a fence is not a requirement
## nor a heading
```
"""


def run(argv, stdin=None):
    out, err = io.StringIO(), io.StringIO()
    old = sys.stdin
    if stdin is not None:
        sys.stdin = io.TextIOWrapper(io.BytesIO(stdin.encode("utf-8")), encoding="utf-8")
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = main(argv)
    finally:
        sys.stdin = old
    return rc, out.getvalue(), err.getvalue()


class Workdir(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.dir = pathlib.Path(self._tmp.name)

    def write(self, name, text, raw=None):
        p = self.dir / name
        if raw is not None:
            p.write_bytes(raw)
        else:
            p.write_text(text, encoding="utf-8", newline="")
        return str(p)


class TestDecompose(unittest.TestCase):
    def setUp(self):
        self.doc = sd.decompose(SPEC)
        self.by_kind = {}
        for i in self.doc["items"]:
            self.by_kind.setdefault(i["kind"], []).append(i)

    def test_requirements_numbered_forms_and_continuation(self):
        texts = [i["text"] for i in self.by_kind["requirement"]]
        self.assertEqual(len(texts), 3)
        self.assertTrue(texts[0].startswith("The parser must reject duplicate keys"))
        self.assertIn("continued on a second line", texts[1])
        self.assertEqual(texts[2], "日本語の入力でも順序を保つ")

    def test_acceptance_bullets_and_checkbox(self):
        texts = [i["text"] for i in self.by_kind["acceptance"]]
        self.assertEqual(texts, ["duplicate keys are rejected with exit code one", "sorted output is byte identical across runs"])

    def test_paths_and_commands(self):
        self.assertEqual([i["text"] for i in self.by_kind["path"]], ["src/widget/parse.py", "tests/test_widget.py"])
        self.assertEqual([i["text"] for i in self.by_kind["command"]], ["pytest -q tests/test_widget.py", "cargo test --all"])

    def test_nothing_inside_a_fence_is_a_requirement_or_heading(self):
        for i in self.doc["items"]:
            self.assertNotIn("inside a fence", i["text"])
            self.assertNotIn("nor a heading", i["section"])
        self.assertEqual(self.doc["counts"], {"acceptance": 2, "command": 2, "path": 2, "requirement": 3})

    def test_deterministic_and_crlf_and_reorder_stable(self):
        a = json.dumps(sd.decompose(SPEC), sort_keys=True)
        self.assertEqual(a, json.dumps(sd.decompose(SPEC), sort_keys=True))
        crlf = sd.decompose(SPEC.replace("\n", "\r\n"))
        self.assertEqual([i["id"] for i in crlf["items"]], [i["id"] for i in self.doc["items"]])
        shifted = sd.decompose("intro line\n\n\n" + SPEC)
        self.assertEqual(sorted(i["id"] for i in shifted["items"]), sorted(i["id"] for i in self.doc["items"]))

    def test_ids_differ_by_text(self):
        ids = [i["id"] for i in self.doc["items"]]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertNotEqual(sd.item_id("requirement", "a b c"), sd.item_id("acceptance", "a b c"))
        self.assertEqual(sd.item_id("requirement", "A  B"), sd.item_id("requirement", "a b"))

    def test_identical_items_collapse_to_the_first_occurrence(self):
        d = sd.decompose("1. same text here\n2. other text there\n3. same text here\n")
        self.assertEqual([(i["text"], i["line"]) for i in d["items"]], [("same text here", 1), ("other text there", 2)])

    def test_japanese_acceptance_heading(self):
        d = sd.decompose("# x\n## 受入条件\n- 出力が安定している\n")
        self.assertEqual([i["kind"] for i in d["items"]], ["acceptance"])

    def test_plain_prose_has_no_counted_items(self):
        d = sd.decompose("just a paragraph\n\n- a bullet outside acceptance\n")
        self.assertEqual([i for i in d["items"] if i["kind"] in sd.COUNTED], [])


class TestCoverage(Workdir):
    def evidence_all(self):
        d = sd.decompose(SPEC)
        return json.dumps({"covers": [i["id"] for i in d["items"] if i["kind"] in sd.COUNTED]})

    def test_pass_when_ids_listed(self):
        res = sd.coverage(SPEC, [self.evidence_all()])
        self.assertEqual(res["rc"], 0)
        self.assertEqual(res["result"], "pass")
        self.assertEqual(len(res["covered"]), 5)
        self.assertTrue(all(c["via"] == "id" for c in res["covered"]))

    def test_pass_when_key_tokens_present(self):
        ev = ("def test_duplicate_keys():\n    # the parser must reject duplicate keys in src/widget/parse.py\n"
              "def test_sorted():\n    # output is sorted by key name, continued on a second line\n"
              "def test_jp():\n    # 日本語の入力でも順序を保つ\n"
              "# duplicate keys are rejected with exit code one\n# sorted output is byte identical across runs\n")
        res = sd.coverage(SPEC, [ev])
        self.assertEqual(res["rc"], 0, res["uncovered"])
        self.assertTrue(any(c["via"] == "tokens" for c in res["covered"]))

    def test_fail_lists_the_uncovered_id(self):
        d = sd.decompose(SPEC)
        counted = [i for i in d["items"] if i["kind"] in sd.COUNTED]
        res = sd.coverage(SPEC, [json.dumps([i["id"] for i in counted[1:]])])
        self.assertEqual(res["rc"], 1)
        self.assertIs(res["result"] == "pass", False)
        self.assertEqual([u["id"] for u in res["uncovered"]], [counted[0]["id"]])

    def test_partial_tokens_do_not_cover(self):
        res = sd.coverage("1. The cache must evict stale entries after timeout\n", ["cache"])
        self.assertEqual(res["rc"], 1)
        self.assertEqual(len(res["uncovered"]), 1)

    def test_word_boundary_not_substring(self):
        res = sd.coverage("1. validate parser output\n", ["invalidated parsers outputs"])
        self.assertEqual(res["rc"], 1)

    def test_zero_items_is_unmeasurable(self):
        res = sd.coverage("plain text, nothing numbered\n", ["anything at all"])
        self.assertEqual(res["rc"], 2)
        self.assertEqual(res["result"], "unmeasurable")

    def test_empty_evidence_is_unmeasurable(self):
        self.assertEqual(sd.coverage(SPEC, ["   \n"])["rc"], 2)
        self.assertEqual(sd.coverage(SPEC, [])["rc"], 2)

    def test_item_without_key_tokens_needs_its_id(self):
        spec = "1. ok\n"
        self.assertEqual(sd.coverage(spec, ["ok ok ok"])["rc"], 1)
        iid = sd.decompose(spec)["items"][0]["id"]
        self.assertEqual(sd.coverage(spec, [iid.upper()])["rc"], 0)


class TestCli(Workdir):
    def test_decompose_file_and_stdin_identical(self):
        p = self.write("s.md", SPEC)
        rc, out, _ = run(["spec", "decompose", "--file", p])
        rc2, out2, _ = run(["spec", "decompose", "--file", "-"], stdin=SPEC)
        self.assertEqual((rc, rc2), (0, 0))
        self.assertEqual(out, out2)
        self.assertEqual(json.loads(out)["schema"], "incierge.spec.v1")

    def test_decompose_unmeasurable(self):
        for argv in (["spec", "decompose"], ["spec", "decompose", "--file", str(self.dir / "missing.md")],
                     ["spec", "decompose", "--file", self.write("e.md", "  \n")],
                     ["spec", "decompose", "--file", self.write("b.md", "", raw=b"\xff\xfe\x00bad")],
                     ["spec", "decompose", "--file", self.write("z.md", "nothing here\n")]):
            rc, _, err = run(argv)
            self.assertEqual(rc, 2, argv)
            self.assertIn("unmeasurable", err)

    def test_coverage_cli_pass_fail_unmeasurable(self):
        spec = self.write("s.md", SPEC)
        ids = [i["id"] for i in sd.decompose(SPEC)["items"] if i["kind"] in sd.COUNTED]
        good = self.write("good.json", json.dumps(ids))
        bad = self.write("bad.json", json.dumps(ids[:-1]))
        rc, out, _ = run(["spec", "coverage", "--spec", spec, "--evidence", good])
        self.assertEqual(rc, 0)
        rc, out, _ = run(["spec", "coverage", "--spec", spec, "--evidence", bad])
        self.assertEqual(rc, 1)
        self.assertIn(ids[-1], out)
        rc, out, _ = run(["spec", "coverage", "--spec", spec, "--evidence", bad, "--json"])
        self.assertEqual((rc, json.loads(out)["rc"]), (1, 1))
        self.assertEqual(run(["spec", "coverage", "--spec", spec, "--evidence", str(self.dir / "none")])[0], 2)
        self.assertEqual(run(["spec", "coverage", "--spec", spec, "--evidence", spec])[0], 2)
        self.assertEqual(run(["spec", "coverage", "--spec", spec])[0], 2)
        self.assertEqual(run(["spec", "coverage", "--spec", self.write("n.md", "no items\n"), "--evidence", good])[0], 2)

    def test_prescription_on_each_verdict(self):
        spec = self.write("s.md", SPEC)
        ids = [i["id"] for i in sd.decompose(SPEC)["items"] if i["kind"] in sd.COUNTED]
        good, bad = self.write("g.json", json.dumps(ids)), self.write("b.json", json.dumps(ids[:1]))
        rc, out, _ = run(["spec", "coverage", "--spec", spec, "--evidence", bad, "--prescription"])
        p = json.loads(out)
        self.assertEqual((rc, p["rc"], p["result"], p["failed_check"]), (1, 1, "fail", "spec.coverage"))
        self.assertEqual(p["changed_paths"], ids[1:6])
        self.assertTrue(p["minimal_repro"].startswith("incierge spec coverage"))
        rc, out, _ = run(["spec", "coverage", "--spec", spec, "--evidence", good, "--prescription"])
        self.assertEqual((rc, json.loads(out)["result"]), (0, "pass"))
        rc, out, _ = run(["spec", "coverage", "--spec", spec, "--evidence", str(self.dir / "x"), "--prescription"])
        self.assertEqual((rc, json.loads(out)["result"]), (2, "unmeasurable"))

    def test_prescription_bounded_on_huge_input(self):
        big = "\n".join("%d. requirement number %d with token%d" % (i, i, i) for i in range(1, 4000)) + "\n"
        spec = self.write("big.md", big)
        ev = self.write("ev.txt", "unrelated")
        rc, out, _ = run(["spec", "coverage", "--spec", spec, "--evidence", ev, "--prescription"])
        p = json.loads(out)
        self.assertEqual(rc, 1)
        self.assertLessEqual(estimate_tokens(p), MAX_TOKENS)
        self.assertLessEqual(len(p["changed_paths"]), 5)

    def test_oversized_file_is_unmeasurable(self):
        p = self.write("huge.md", "", raw=b"1. x\n" * (sd.MAX_BYTES // 5 + 10))
        self.assertEqual(run(["spec", "decompose", "--file", p])[0], 2)


class TestMcp(unittest.TestCase):
    def call(self, **kw):
        return dispatch_guard_tool(ROOT, "incierge_spec_coverage", kw)

    def test_verdicts_carry_a_prescription(self):
        ids = [i["id"] for i in sd.decompose(SPEC)["items"] if i["kind"] in sd.COUNTED]
        ok = self.call(spec_text=SPEC, evidence=[" ".join(ids)])
        self.assertIs(ok["isError"], False)
        self.assertEqual(ok["result"]["prescription"]["result"], "pass")
        bad = self.call(spec_text=SPEC, evidence=[ids[0]])
        self.assertIs(bad["isError"], True)
        self.assertEqual(bad["result"]["prescription"]["failed_check"], "spec.coverage")
        un = self.call(spec_text="nothing", evidence=["x"])
        self.assertIs(un["isError"], True)
        self.assertEqual(un["result"]["prescription"]["result"], "unmeasurable")
        self.assertEqual(self.call(spec_text=SPEC)["result"]["rc"], 2)


if __name__ == "__main__":
    unittest.main()
