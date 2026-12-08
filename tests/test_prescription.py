#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""The compact prescription (`--prescription`, and the Guard MCP tool responses).

Three controls: pass (a pass is `pass`, rc 0), fail (a failed check is `fail`, rc 1, with the named check and a
repro) and unmeasurable (a check that could not be measured is `unmeasurable`, rc 2, and never `pass`). Plus the
bounds: at most 300 tokens, structured fields only, no raw log.
"""
import contextlib
import importlib.util
import io
import json
import pathlib
import shutil
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))


def _load(name):
    spec = importlib.util.spec_from_file_location(name, str(pathlib.Path(__file__).resolve().parent / (name + ".py")))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


g = _load("_gitrepo")
ms = _load("_minischema")
from incierge import prescription as rx  # noqa: E402
from incierge.cli import main  # noqa: E402
from incierge.guard.mcp_server import handle_guard_jsonrpc  # noqa: E402

SCHEMA = json.loads((SRC / "incierge" / "schemas" / "prescription.schema.json").read_text(encoding="utf-8"))
PY = sys.executable
OK_CHECK = '%s -c "print(1)"' % PY
# the marker is assembled at run time, so it is in the check's output but nowhere in its command line
FAIL_CHECK = '%s -c "import sys; print((\'SECRET\' + \'-LOG-LINE \') * 400); sys.exit(3)"' % PY


def run(argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = main(argv)
    return rc, out.getvalue(), err.getvalue()


def check_doc(doc):
    """The one acceptance function: schema-valid, within the token budget, and rc/result consistent."""
    errs = ms.errors(doc, SCHEMA)
    if rx.estimate_tokens(doc) > rx.MAX_TOKENS:
        errs.append("over %d tokens (%d)" % (rx.MAX_TOKENS, rx.estimate_tokens(doc)))
    return errs


class CliBase(unittest.TestCase):
    def setUp(self):
        self.repo = g.make_repo({"app.py": "VALUE = 1\n"})
        self.addCleanup(shutil.rmtree, str(self.repo), True)
        self.sha = g.commit_file(self.repo, "app.py", "VALUE = 2\n", "bump")

    def quarantine(self, *checks):
        argv = ["quarantine", "check", "--repo", str(self.repo), "--sha", self.sha, "--prescription"]
        for c in checks:
            argv += ["--check", c]
        rc, out, err = run(argv)
        return rc, out, json.loads(out)


class TestCliThreeControls(CliBase):
    def test_pass(self):
        rc, out, doc = self.quarantine(OK_CHECK)
        self.assertEqual((rc, doc["rc"], doc["result"]), (0, 0, "pass"))
        self.assertEqual(check_doc(doc), [])
        self.assertEqual(doc["changed_paths"], ["app.py"])

    def test_fail_names_the_check_and_a_repro_and_carries_no_log(self):
        rc, out, doc = self.quarantine(FAIL_CHECK)
        self.assertEqual((rc, doc["rc"], doc["result"]), (1, 1, "fail"))
        self.assertEqual(check_doc(doc), [])
        self.assertIn("check:", doc["failed_check"])
        self.assertTrue(doc["minimal_repro"].startswith("incierge quarantine check"))
        self.assertNotIn("SECRET-LOG-LINE", out, "raw check output must never reach the prescription")
        self.assertEqual(out.count("\n"), 1, "one JSON line")

    def test_unmeasurable_is_rc2_never_pass(self):
        rc, out, doc = self.quarantine()            # no --check: 0 checks is not a pass
        self.assertEqual((rc, doc["rc"], doc["result"]), (2, 2, "unmeasurable"))
        self.assertEqual(check_doc(doc), [])
        rc2, _, doc2 = self.quarantine("definitely-not-a-command-xyz --flag")
        self.assertEqual((rc2, doc2["result"]), (2, "unmeasurable"))

    def test_rollback_three_controls(self):
        g.git(self.repo, "reset", "-q", "--hard", "HEAD")
        base = ["rollback", "--repo", str(self.repo), "--known-good", "HEAD~1", "--dry-run", "--prescription"]
        rc, out, _e = run(base + ["--probe", OK_CHECK])
        self.assertEqual((rc, json.loads(out)["result"]), (0, "pass"))
        rc, out, _e = run(base + ["--probe", FAIL_CHECK])
        doc = json.loads(out)
        self.assertEqual((rc, doc["result"], check_doc(doc)), (1, "fail", []))
        self.assertNotIn("SECRET-LOG-LINE", out)
        rc, out, _e = run(base + ["--probe", "definitely-not-a-command-xyz"])
        doc = json.loads(out)
        self.assertEqual((rc, doc["result"], check_doc(doc)), (2, "unmeasurable", []))

    def test_gate_three_controls(self):
        clean = self.repo / "clean.py"
        clean.write_text("def f(x):\n    return x + 1\n", encoding="utf-8")
        bad = self.repo / "bad.py"
        bad.write_text("def test_x():\n    assert True\n", encoding="utf-8")
        rc, out, _e = run(["gate", str(clean), "--prescription"])
        self.assertEqual((rc, json.loads(out)["result"]), (0, "pass"))
        rc, out, _e = run(["gate", str(bad), "--prescription"])
        doc = json.loads(out)
        self.assertEqual((rc, doc["result"], check_doc(doc)), (1, "fail", []))
        rc, out, _e = run(["gate", str(self.repo / "missing.py"), "--prescription"])
        doc = json.loads(out)
        self.assertEqual((rc, doc["result"], check_doc(doc)), (2, "unmeasurable", []))


class TestBoundsAndContract(unittest.TestCase):
    def test_worst_case_is_within_300_tokens_and_the_schema(self):
        doc = rx.make("fail", 1, "x" * 5000, "y" * 5000, ["p" * 500] * 40, "n" * 5000)
        self.assertEqual(check_doc(doc), [])
        self.assertLessEqual(len(doc["changed_paths"]), rx.MAX_PATHS)
        self.assertLessEqual(rx.estimate_tokens(doc), rx.MAX_TOKENS)

    def test_multiline_and_non_ascii_input_becomes_one_ascii_line(self):
        doc = rx.make("fail", 1, "line1\nline2\tテスト", "repro\r\nx", ["a/é.py"], "n")
        self.assertEqual(check_doc(doc), [])
        self.assertNotIn("\n", doc["failed_check"] + doc["minimal_repro"])
        self.assertTrue((doc["failed_check"] + doc["changed_paths"][0]).isascii())

    def test_unmeasurable_cannot_be_built_as_pass_or_rc0(self):
        for bad in (("unmeasurable", 0), ("unmeasurable", 1), ("pass", 2), ("fail", 0), ("fail", 2), ("bogus", 1)):
            with self.assertRaises(ValueError, msg=str(bad)):
                rx.make(*bad, "c", "r")
        with self.assertRaises(ValueError):
            rx.make("fail", 1)              # a failure names its check and repro

    def test_schema_rejects_each_broken_document(self):
        good = rx.make("fail", 1, "c", "r", ["p"], "n")
        self.assertEqual(ms.errors(good, SCHEMA), [])
        broken = [
            dict(good, result="unmeasurable"),                    # unmeasurable with rc 1
            dict(good, result="pass"),                            # pass with rc 1
            dict(good, rc=0),                                     # fail with rc 0
            dict(good, result="maybe"),
            dict(good, failed_check=""),                          # a failure with no named check
            dict(good, extra="raw log"),                          # unknown field
            dict(good, changed_paths=["p"] * 6),                  # list bound
            dict(good, next_step="n" * 141),                      # string bound
            dict(good, minimal_repro="a\nb"),                     # multi-line
            {k: v for k, v in good.items() if k != "next_step"},  # missing field
        ]
        for b in broken:
            self.assertNotEqual(ms.errors(b, SCHEMA), [], b)
        self.assertEqual(ms.errors(dict(good, rc=3), SCHEMA), [], "rollback recovered is fail with rc 3")

    def test_an_unreadable_quarantine_verdict_is_never_pass(self):
        doc = rx.from_quarantine({"result": "pass", "rc": 2, "items": []}, type("A", (), {"repo": ".", "check": ["t"]})())
        self.assertEqual((doc["result"], doc["rc"]), ("unmeasurable", 2))


class TestGuardMcp(unittest.TestCase):
    def setUp(self):
        self.root = pathlib.Path(g.tempfile.mkdtemp(prefix="incierge-guard-"))
        self.addCleanup(shutil.rmtree, str(self.root), True)

    def call(self, name, args):
        resp = handle_guard_jsonrpc(self.root, {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": args}})
        return resp["result"]["isError"], json.loads(resp["result"]["content"][0]["text"])

    def test_pass_has_no_prescription(self):
        err, body = self.call("incierge_check_edit_safety", {"file_path": "src/app.py"})
        self.assertFalse(err)
        self.assertNotIn("prescription", body)

    def test_fail_carries_a_valid_prescription(self):
        err, body = self.call("incierge_check_edit_safety", {"file_path": "LICENSE"})
        self.assertTrue(err)
        self.assertEqual(check_doc(body["prescription"]), [])
        self.assertEqual((body["prescription"]["result"], body["prescription"]["rc"]), ("fail", 1))
        err, body = self.call("incierge_sandbox_evaluate", {"command": "rm -rf /"})
        self.assertTrue(err)
        self.assertEqual(check_doc(body["prescription"]), [])

    def test_unmeasurable_is_rc2_and_is_an_error(self):
        err, body = self.call("incierge_precommit_check", {"files": ["does_not_exist.py"]})
        self.assertTrue(err, "an unmeasurable file is not a pass")
        p = body["prescription"]
        self.assertEqual((p["result"], p["rc"], check_doc(p)), ("unmeasurable", 2, []))

    def test_every_error_of_every_tool_has_a_valid_prescription_or_is_a_protocol_error(self):
        cases = [("incierge_evaluate_question", {"text": "should I proceed?"}),
                 ("incierge_govern_tool_call", {"tool_name": "Bash", "tool_args": {"command": "rm -rf /"}}),
                 ("incierge_precommit_check", {"files": ["LICENSE"]})]
        for name, args in cases:
            err, body = self.call(name, args)
            self.assertTrue(err, name)
            self.assertEqual(check_doc(body["prescription"]), [], name)


if __name__ == "__main__":
    unittest.main()
