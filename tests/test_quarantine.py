#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""`incierge quarantine check`: pass / fail / unmeasurable, each with its own negative control."""
import contextlib
import io
import json
import os
import pathlib
import shutil
import sys
import tempfile
import unittest
from unittest import mock

import importlib.util  # noqa: E402


def _load_helper():
    """Load the sibling test helper by path (stdlib only; `tests/` is not an installed package)."""
    spec = importlib.util.spec_from_file_location("_gitrepo", str(pathlib.Path(__file__).resolve().parent / "_gitrepo.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


g = _load_helper()
from incierge import quarantine as q  # noqa: E402
from incierge.cli import main  # noqa: E402

PY = sys.executable
OK_CHECK = '%s -c "print(\'ran 1 check\')"' % PY
FAIL_CHECK = '%s -c "import sys; sys.exit(3)"' % PY


def run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = main(argv)
    return rc, out.getvalue(), err.getvalue()


class QuarantineBase(unittest.TestCase):
    def setUp(self):
        self.repo = g.make_repo({"app.py": "VALUE = 1\n"})
        self.addCleanup(shutil.rmtree, str(self.repo), True)
        self.sha = g.commit_file(self.repo, "app.py", "VALUE = 2\n", "bump")
        g.git(self.repo, "reset", "-q", "--hard", "HEAD~1")        # the checkout is back before the patch
        self.head = g.git(self.repo, "rev-parse", "HEAD")

    def assertCheckoutUntouched(self):
        self.assertEqual(g.git(self.repo, "rev-parse", "HEAD"), self.head)
        self.assertEqual(g.git(self.repo, "status", "--porcelain"), "")
        self.assertEqual(g.git(self.repo, "worktree", "list").count("\n"), 0, "no leftover worktree")
        self.assertEqual((self.repo / "app.py").read_text(), "VALUE = 1\n")


class TestVerdicts(QuarantineBase):
    def test_passing_check_is_pass_rc_0(self):
        doc = q.quarantine_check(self.repo, sha=self.sha, checks=[OK_CHECK])
        self.assertEqual((doc["result"], doc["rc"]), ("pass", 0), doc)
        self.assertEqual(doc["changed_paths"], ["app.py"])
        self.assertEqual(doc["model_calls"], 0)
        self.assertCheckoutUntouched()

    def test_the_check_runs_on_the_patched_tree(self):
        probe = '%s -c "import sys; sys.exit(0 if open(\'app.py\').read()==\'VALUE = 2\\n\' else 1)"' % PY
        self.assertEqual(q.quarantine_check(self.repo, sha=self.sha, checks=[probe])["result"], "pass")
        stale = probe.replace("VALUE = 2", "VALUE = 1")
        self.assertEqual(q.quarantine_check(self.repo, sha=self.sha, checks=[stale])["result"], "fail",
                         "a check of the OLD content must fail: the patch is applied")

    def test_failing_check_is_fail_rc_1(self):
        doc = q.quarantine_check(self.repo, sha=self.sha, checks=[OK_CHECK, FAIL_CHECK])
        self.assertEqual((doc["result"], doc["rc"]), ("fail", 1), doc)
        self.assertIn("exit 3", doc["why"])
        self.assertCheckoutUntouched()

    def test_fail_outranks_unmeasurable(self):
        doc = q.quarantine_check(self.repo, sha=self.sha, checks=[FAIL_CHECK, "definitely-not-a-command-xyz"])
        self.assertEqual(doc["result"], "fail")

    def test_no_check_is_unmeasurable_not_pass(self):
        doc = q.quarantine_check(self.repo, sha=self.sha, checks=[])
        self.assertEqual((doc["result"], doc["rc"]), ("unmeasurable", 2))

    def test_a_check_that_cannot_start_is_unmeasurable(self):
        doc = q.quarantine_check(self.repo, sha=self.sha, checks=["definitely-not-a-command-xyz --flag"])
        self.assertEqual((doc["result"], doc["rc"]), ("unmeasurable", 2), doc)
        for rc, err in (
            (71, "sandbox-exec: execvp() of 'missing-cmd' failed: No such file or directory\n"),
            (1, "bwrap: execvp missing-cmd: No such file or directory\n"),
            (127, "unshare: failed to execute missing-cmd: No such file or directory\n"),
        ):
            self.assertEqual(q.read_check_run(["missing-cmd"], rc, "", err)["state"], "unmeasurable", err)
        # negative control: a check that actually ran and exited 71 or 1 is measured -> fail, never unmeasurable
        for rc in (1, 71):
            self.assertEqual(
                q.read_check_run(["python3"], rc, "", "AssertionError: No such file or directory\n")["state"],
                "measured",
            )
        exit71 = '%s -c "import sys; sys.stderr.write(\'No such file or directory\\n\'); sys.exit(71)"' % PY
        neg = q.quarantine_check(self.repo, sha=self.sha, checks=[exit71])
        self.assertEqual((neg["result"], neg["rc"]), ("fail", 1), neg)

    def test_a_suite_that_ran_no_test_is_unmeasurable(self):
        empty_suite = '%s -c "import sys; print(\'Ran 0 tests in 0.000s\', file=sys.stderr)"' % PY
        doc = q.quarantine_check(self.repo, sha=self.sha, checks=[empty_suite])
        self.assertEqual(doc["result"], "unmeasurable", "0 tests run is not a pass")

    def test_patch_that_does_not_apply_is_unmeasurable(self):
        bad = self.repo.parent / ("bad-%d.patch" % os.getpid())
        bad.write_text("--- a/nothing.py\n+++ b/nothing.py\n@@ -1 +1 @@\n-x\n+y\n", encoding="utf-8")
        self.addCleanup(bad.unlink)
        doc = q.quarantine_check(self.repo, patch=bad, checks=[OK_CHECK])
        self.assertEqual((doc["result"], doc["rc"]), ("unmeasurable", 2), doc)
        self.assertIn("does not apply", doc["why"])
        self.assertCheckoutUntouched()

    def test_empty_patch_is_unmeasurable(self):
        empty = self.repo.parent / ("empty-%d.patch" % os.getpid())
        empty.write_text("", encoding="utf-8")
        self.addCleanup(empty.unlink)
        self.assertEqual(q.quarantine_check(self.repo, patch=empty, checks=[OK_CHECK])["result"], "unmeasurable")

    def test_unreadable_patch_and_unknown_sha_are_unmeasurable(self):
        self.assertEqual(q.quarantine_check(self.repo, patch="/nonexistent/x.patch", checks=[OK_CHECK])["result"], "unmeasurable")
        self.assertEqual(q.quarantine_check(self.repo, sha="0" * 40, checks=[OK_CHECK])["result"], "unmeasurable")

    def test_not_a_git_checkout_is_unmeasurable(self):
        with tempfile.TemporaryDirectory() as td:
            self.assertEqual(q.quarantine_check(td, sha="HEAD", checks=[OK_CHECK])["result"], "unmeasurable")

    def test_range_mode(self):
        doc = q.quarantine_check(self.repo, rng="%s^..%s" % (self.sha, self.sha), checks=[OK_CHECK])
        self.assertEqual(doc["result"], "pass", doc)

    def test_patch_file_mode(self):
        diff = g.git(self.repo, "diff", "%s^..%s" % (self.sha, self.sha), "--binary") + "\n"
        pf = self.repo.parent / ("good-%d.patch" % os.getpid())
        pf.write_text(diff, encoding="utf-8")
        self.addCleanup(pf.unlink)
        doc = q.quarantine_check(self.repo, patch=pf, checks=[OK_CHECK])
        self.assertEqual(doc["result"], "pass", doc)

    def test_time_budget_spent_is_unmeasurable(self):
        doc = q.quarantine_check(self.repo, sha=self.sha, checks=[OK_CHECK], timeout_s=0)
        self.assertEqual(doc["result"], "unmeasurable")


class TestNoModel(QuarantineBase):
    def test_model_runner_check_is_refused_and_never_started(self):
        started = []

        def spy(argv, cwd, env, timeout):
            started.append(argv)
            return 0, "ok", ""

        for cmd in ("claude -p fix", "codex exec go", 'bash -c "agy chat"', "env X=1 cursor-agent run"):
            doc = q.quarantine_check(self.repo, sha=self.sha, checks=[cmd], runner=spy)
            self.assertEqual(doc["result"], "unmeasurable", cmd)
            self.assertTrue(doc["items"][0].get("refused"), cmd)
        self.assertEqual(started, [], "a model runner must never be started")

    def test_a_plain_check_is_started_through_the_runner(self):
        started = []

        def spy(argv, cwd, env, timeout):
            started.append(argv)
            return 0, "ok", ""

        self.assertEqual(q.quarantine_check(self.repo, sha=self.sha, checks=["echo hi"], runner=spy)["result"], "pass")
        self.assertEqual(len(started), 1)

    def test_model_credentials_are_stripped_from_the_check_environment(self):
        probe = ('%s -c "import os,sys; sys.exit(1 if os.environ.get(\'ANTHROPIC_API_KEY\') or os.environ.get(\'OPENAI_API_KEY\') '
                 'or os.environ.get(\'INCIERGE_NO_MODEL\')!=\'1\' else 0)"' % PY)
        with mock.patch.dict(os.environ, {"ANTHROPIC_API_KEY": "sk-test", "OPENAI_API_KEY": "sk-test2"}):
            doc = q.quarantine_check(self.repo, sha=self.sha, checks=[probe])
        self.assertEqual(doc["result"], "pass", doc)

    def test_is_model_command_false_side(self):
        self.assertEqual(q.is_model_command(["pytest", "-q"]), "")
        self.assertEqual(q.is_model_command(["claude"]), "claude")


class TestCli(QuarantineBase):
    def test_cli_pass_fail_unmeasurable_exit_codes(self):
        base = ["quarantine", "check", "--repo", str(self.repo), "--sha", self.sha, "--json"]
        rc, out, _ = run_cli(base + ["--check", OK_CHECK])
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(out)["result"], "pass")
        rc, out, _ = run_cli(base + ["--check", OK_CHECK, "--check", FAIL_CHECK])
        self.assertEqual(rc, 1)
        rc, out, _ = run_cli(base)
        self.assertEqual(rc, 2)
        self.assertEqual(json.loads(out)["result"], "unmeasurable")

    def test_cli_refuses_a_model_runner_check(self):
        rc, out, _ = run_cli(["quarantine", "check", "--repo", str(self.repo), "--sha", self.sha, "--check", "claude -p x", "--json"])
        self.assertEqual(rc, 2)
        self.assertIn("model runner", json.loads(out)["items"][0]["why"])

    def test_cli_needs_one_diff_source(self):
        with self.assertRaises(SystemExit):
            with contextlib.redirect_stderr(io.StringIO()):
                main(["quarantine", "check", "--repo", str(self.repo), "--check", OK_CHECK])



class TestRunsPytest(unittest.TestCase):
    def test_pytest_tokens_are_a_pytest_run(self):
        self.assertTrue(q.runs_pytest(["pytest -q"]))
        self.assertTrue(q.runs_pytest(["python3 -m pytest -q tests"]))
        self.assertTrue(q.runs_pytest(["/usr/local/bin/pytest", "-q"]))

    def test_an_interpreter_under_a_pytest_path_is_not_a_pytest_run(self):
        self.assertIs(q.runs_pytest(["/opt/tools/pytest/bin/python -c 'import sys; sys.exit(3)'"]), False)
        self.assertIs(q.runs_pytest(["echo pytest-like"]), False)

    def test_exit_3_of_a_non_pytest_check_is_measured(self):
        argv = ["/opt/tools/pytest/bin/python -c 'import sys; sys.exit(3)'"]
        self.assertEqual(q.read_check_run(argv, 3, "", "")["state"], "measured")
        self.assertEqual(q.read_check_run(["pytest -q"], 3, "", "")["state"], "unmeasurable")

if __name__ == "__main__":
    unittest.main()
