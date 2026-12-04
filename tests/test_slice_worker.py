#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""The direct slice executor (incierge.loop.slice_worker): one signed token in, one verified slice out."""
import contextlib
import dataclasses
import io
import json
import os
import pathlib
import shlex
import shutil
import subprocess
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
from incierge.cli import main  # noqa: E402
from incierge.loop import slice_worker as sw  # noqa: E402
from incierge.loop.engine import gate_authorize  # noqa: E402

PY = sys.executable
VERIFY_OK = '%s -c "print(\'1 check ok\')"' % PY
VERIFY_RED = '%s -c "import sys; sys.exit(1)"' % PY


def quote_arg(arg):
    """One command word quoted for the OS the command runs on: POSIX shell quoting on POSIX, the Microsoft C runtime
    quoting (`subprocess.list2cmdline`) on Windows, where a single-quoted word is not a quoted word."""
    return subprocess.list2cmdline([arg]) if os.name == "nt" else shlex.quote(arg)


def writer_template(rel, text):
    """A runner command template that writes `rel` in the worktree."""
    code = "import pathlib; p=pathlib.Path(%r); p.parent.mkdir(parents=True, exist_ok=True); p.write_text(%r)" % (rel, text)
    return "%s -c %s" % (PY, quote_arg(code))


class SliceBase(unittest.TestCase):
    def setUp(self):
        self.home = tempfile.mkdtemp(prefix="incierge-home-")
        self.addCleanup(shutil.rmtree, self.home, True)
        self.repo = g.make_repo({"src/app.py": "x = 1\n", ".gitignore": ".incierge/\n"})
        self.addCleanup(shutil.rmtree, str(self.repo), True)
        self.log = pathlib.Path(self.home) / "slice_runs.jsonl"
        self.token = gate_authorize(self.repo, "OC-1", "build", ["src/app.py", ".github/ci.yml"])
        self.head = g.git(self.repo, "rev-parse", "HEAD")

    def run_slice(self, env, token=None, **kw):
        kw.setdefault("verify_cmd", VERIFY_OK)
        return sw.run_slice(self.repo, token or self.token, env=dict(os.environ, **env), record_path=self.log, **kw)


class TestHelpers(unittest.TestCase):
    def test_rel_path_strips_a_prefix_not_characters(self):
        self.assertEqual(sw.rel_path("./a/b"), "a/b")
        self.assertEqual(sw.rel_path(".github/ci.yml"), ".github/ci.yml")
        self.assertEqual(sw.rel_path("  ././x "), "x")

    def test_fallback_order(self):
        self.assertEqual(sw.ordered_fallback_runners("codex")[:2], ["codex", "claude"])
        self.assertEqual(sw.ordered_fallback_runners("agy", ["gemma", "muse", "bogus"])[:3], ["agy", "gemma", "muse"])
        self.assertEqual(sorted(sw.ordered_fallback_runners("claude")), sorted(sw.RUNNERS))
        with self.assertRaises(ValueError):
            sw.ordered_fallback_runners("bogus")

    def test_write_set_membership_has_a_false_side(self):
        self.assertTrue(sw.in_write_set("src/a.py", ["src/a.py"]))
        self.assertTrue(sw.in_write_set("src/pkg/a.py", ["src/"]))
        self.assertTrue(sw.in_write_set("src/pkg/a.py", ["src"]))
        self.assertFalse(sw.in_write_set("src2/a.py", ["src"]))
        self.assertFalse(sw.in_write_set("other.py", ["src/a.py"]))


class TestRun(SliceBase):
    def test_a_verified_slice_is_ready_on_its_own_branch_and_main_does_not_move(self):
        doc = self.run_slice({"INCIERGE_RUNNER_CLAUDE": writer_template("src/app.py", "x = 2\n")})
        self.assertEqual((doc["state"], doc["rc"], doc["runner"]), ("ready", 0, "claude"), doc)
        self.assertEqual(g.git(self.repo, "rev-parse", "HEAD"), self.head)
        self.assertEqual(g.git(self.repo, "show", "%s:src/app.py" % doc["branch"]), "x = 2")
        self.assertEqual(g.git(self.repo, "worktree", "list").count("\n"), 0)

    def test_land_fast_forwards_the_current_branch(self):
        doc = self.run_slice({"INCIERGE_RUNNER_CLAUDE": writer_template("src/app.py", "x = 3\n")}, land=True)
        self.assertEqual((doc["state"], doc["rc"]), ("landed", 0), doc)
        self.assertEqual((self.repo / "src/app.py").read_text(), "x = 3\n")

    def test_land_is_refused_on_a_dirty_checkout(self):
        (self.repo / "src/app.py").write_text("x = 99\n")
        doc = self.run_slice({"INCIERGE_RUNNER_CLAUDE": writer_template("src/app.py", "x = 3\n")}, land=True)
        self.assertEqual((doc["state"], doc["rc"]), ("refused", 1), doc)
        self.assertEqual((self.repo / "src/app.py").read_text(), "x = 99\n", "uncommitted work is left alone")

    def test_a_dotfile_in_the_write_set_is_authorized(self):
        doc = self.run_slice({"INCIERGE_RUNNER_CLAUDE": writer_template(".github/ci.yml", "on: push\n")})
        self.assertEqual(doc["state"], "ready", doc)

    def test_a_change_outside_the_write_set_is_refused_and_not_committed(self):
        doc = self.run_slice({"INCIERGE_RUNNER_CLAUDE": writer_template("src/other.py", "evil = 1\n")})
        self.assertEqual((doc["state"], doc["rc"]), ("refused", 1), doc)
        self.assertEqual(doc["out_of_scope"], ["src/other.py"])
        self.assertEqual(g.git(self.repo, "branch", "--list", "incierge/slice-*"), "", "no branch is left")

    def test_failing_verify_is_failed_not_landed(self):
        doc = self.run_slice({"INCIERGE_RUNNER_CLAUDE": writer_template("src/app.py", "x = 2\n")}, verify_cmd=VERIFY_RED, land=True)
        self.assertEqual((doc["state"], doc["rc"]), ("failed", 1), doc)
        self.assertEqual((self.repo / "src/app.py").read_text(), "x = 1\n")

    def test_verify_that_ran_no_test_is_unmeasurable(self):
        empty = '%s -c "import sys; print(\'Ran 0 tests in 0.0s\', file=sys.stderr)"' % PY
        doc = self.run_slice({"INCIERGE_RUNNER_CLAUDE": writer_template("src/app.py", "x = 2\n")}, verify_cmd=empty)
        self.assertEqual((doc["state"], doc["rc"]), ("unmeasurable", 2), doc)

    def test_no_verify_command_is_unmeasurable(self):
        doc = self.run_slice({"INCIERGE_RUNNER_CLAUDE": writer_template("src/app.py", "x = 2\n")}, verify_cmd="")
        self.assertEqual(doc["rc"], 2)

    def test_no_runner_configured_is_unmeasurable(self):
        env = {k: v for k, v in os.environ.items() if not k.startswith("INCIERGE_RUNNER_")}
        doc = sw.run_slice(self.repo, self.token, env=env, verify_cmd=VERIFY_OK, record_path=self.log)
        self.assertEqual((doc["state"], doc["rc"]), ("unmeasurable", 2))

    def test_an_empty_slice_is_unmeasurable(self):
        doc = self.run_slice({"INCIERGE_RUNNER_CLAUDE": "%s -c pass" % PY})
        self.assertEqual((doc["state"], doc["rc"]), ("unmeasurable", 2), doc)

    def test_fallback_runner_takes_over_when_the_first_fails(self):
        doc = self.run_slice({"INCIERGE_RUNNER_CLAUDE": '%s -c "import sys; sys.exit(7)"' % PY,
                              "INCIERGE_RUNNER_CODEX": writer_template("src/app.py", "x = 5\n")}, runner="claude")
        self.assertEqual((doc["state"], doc["runner"]), ("ready", "codex"), doc)
        self.assertEqual([a["result"] for a in doc["attempts"]], ["fail", "pass"])

    def test_every_runner_failing_is_failed(self):
        doc = self.run_slice({"INCIERGE_RUNNER_CLAUDE": '%s -c "import sys; sys.exit(7)"' % PY})
        self.assertEqual((doc["state"], doc["rc"]), ("failed", 1), doc)

    def test_every_run_is_recorded(self):
        self.run_slice({"INCIERGE_RUNNER_CLAUDE": writer_template("src/app.py", "x = 2\n")})
        rows = [json.loads(ln) for ln in self.log.read_text().splitlines()]
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["state"], "ready")


class TestTokenRefusals(SliceBase):
    ENV = {}

    def run_refused(self, token, why_part):
        env = {"INCIERGE_RUNNER_CLAUDE": writer_template("src/app.py", "x = 2\n")}
        doc = self.run_slice(env, token=token)
        self.assertEqual((doc["state"], doc["rc"]), ("refused", 1), doc)
        self.assertIn(why_part, doc["why"])
        self.assertEqual(g.git(self.repo, "rev-parse", "HEAD"), self.head)

    def test_tampered_write_set(self):
        self.run_refused(dataclasses.replace(self.token, write_files=["src/app.py", "evil.py"]), "signature_mismatch")

    def test_tampered_signature(self):
        self.run_refused(dataclasses.replace(self.token, signature="0" * 64), "signature_mismatch")

    def test_expired_token(self):
        old = gate_authorize(self.repo, "OC-2", "build", ["src/app.py"], now_epoch=1000, ttl_seconds=60)
        self.run_refused(old, "token_expired")

    def test_scout_token_has_no_write_set_to_run(self):
        scout = gate_authorize(self.repo, "OC-3", "scout", [])
        self.run_refused(scout, "stage")

    def test_garbage_token(self):
        self.run_refused({"token_id": "x"}, "token refused")


class TestCli(SliceBase):
    def test_cli_runs_a_token_file(self):
        tf = pathlib.Path(self.home) / "token.json"
        tf.write_text(json.dumps(dataclasses.asdict(self.token)), encoding="utf-8")
        out = io.StringIO()
        env = dict(os.environ, INCIERGE_RUNNER_CLAUDE=writer_template("src/app.py", "x = 4\n"), INCIERGE_HOME=self.home)
        with mock.patch.dict(os.environ, env), contextlib.redirect_stdout(out):
            rc = main(["slice", "run", "--repo", str(self.repo), "--token-file", str(tf), "--verify", VERIFY_OK, "--json"])
        self.assertEqual(rc, 0, out.getvalue())
        self.assertEqual(json.loads(out.getvalue())["state"], "ready")

    def test_cli_unknown_runner_is_rejected(self):
        with self.assertRaises(SystemExit):
            with contextlib.redirect_stderr(io.StringIO()):
                main(["slice", "run", "--token-file", "x", "--runner", "bogus"])


if __name__ == "__main__":
    unittest.main()
