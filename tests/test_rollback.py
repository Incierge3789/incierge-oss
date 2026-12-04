#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""`incierge rollback`: the one-shot, model-free reflex. Healthy / recovered / failed / unmeasurable, each distinct."""
import contextlib
import io
import json
import os
import pathlib
import shutil
import sys
import tempfile
import unittest

import importlib.util  # noqa: E402


def _load_helper():
    """Load the sibling test helper by path (stdlib only; `tests/` is not an installed package)."""
    spec = importlib.util.spec_from_file_location("_gitrepo", str(pathlib.Path(__file__).resolve().parent / "_gitrepo.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


g = _load_helper()
from incierge import rollback as rb  # noqa: E402
from incierge.cli import main  # noqa: E402

PY = sys.executable
# the probe is healthy while the file `state.txt` says ok
PROBE = '%s -c "import sys; sys.exit(0 if open(\'state.txt\').read().strip()==\'ok\' else 1)"' % PY


def run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = main(argv)
    return rc, out.getvalue(), err.getvalue()


class Base(unittest.TestCase):
    def setUp(self):
        self.home = tempfile.mkdtemp(prefix="incierge-home-")
        self.addCleanup(shutil.rmtree, self.home, True)
        self._env = os.environ.get("INCIERGE_HOME")
        os.environ["INCIERGE_HOME"] = self.home
        self.addCleanup(lambda: os.environ.pop("INCIERGE_HOME", None) if self._env is None else os.environ.__setitem__("INCIERGE_HOME", self._env))
        self.repo = g.make_repo({"state.txt": "ok\n"})
        self.addCleanup(shutil.rmtree, str(self.repo), True)
        self.good = g.git(self.repo, "rev-parse", "HEAD")
        self.bad = g.commit_file(self.repo, "state.txt", "broken\n", "bad deploy")


class TestOneShot(Base):
    def test_healthy_probe_does_nothing_rc_0(self):
        g.git(self.repo, "reset", "-q", "--hard", self.good)
        doc = rb.rollback(self.repo, known_good=self.good, probe=PROBE)
        self.assertEqual((doc["state"], doc["rc"], doc["action"]), ("ok", 0, "none"), doc)
        self.assertEqual(g.git(self.repo, "rev-parse", "HEAD"), self.good)

    def test_failing_probe_rolls_back_and_confirms_rc_3(self):
        doc = rb.rollback(self.repo, known_good=self.good, probe=PROBE)
        self.assertEqual((doc["state"], doc["rc"], doc["action"]), ("recovered", 3, "rolled_back"), doc)
        self.assertEqual(g.git(self.repo, "rev-parse", "HEAD"), self.good)
        self.assertEqual(doc["probe"]["result"], "fail")
        self.assertEqual(doc["probe_after"]["result"], "pass")

    def test_dry_run_changes_nothing_and_reports_rc_1(self):
        doc = rb.rollback(self.repo, known_good=self.good, probe=PROBE, dry_run=True)
        self.assertEqual((doc["state"], doc["rc"], doc["action"]), ("would_roll_back", 1, "would_roll_back"), doc)
        self.assertEqual(g.git(self.repo, "rev-parse", "HEAD"), self.bad)
        # negative control: a dry run never switches the checkout
        self.assertFalse(doc.get("switch"), "a dry run must not have attempted a switch")

    def test_still_failing_after_the_rollback_is_rc_1(self):
        always_red = '%s -c "import sys; sys.exit(1)"' % PY
        doc = rb.rollback(self.repo, known_good=self.good, probe=always_red)
        self.assertEqual((doc["state"], doc["rc"], doc["action"]), ("failed", 1, "rolled_back_still_failing"), doc)

    def test_probe_that_cannot_run_is_unmeasurable_and_nothing_moves(self):
        doc = rb.rollback(self.repo, known_good=self.good, probe="definitely-not-a-command-xyz")
        self.assertEqual((doc["state"], doc["rc"]), ("unmeasurable", 2), doc)
        self.assertEqual(g.git(self.repo, "rev-parse", "HEAD"), self.bad, "an instrument that could not run is not a failure")
        # negative control: no rollback was attempted, so no switch document exists
        self.assertFalse(doc.get("switch"), "no switch was attempted")

    def test_model_runner_probe_is_refused(self):
        doc = rb.rollback(self.repo, known_good=self.good, probe="claude -p are-we-ok")
        self.assertEqual((doc["state"], doc["rc"]), ("unmeasurable", 2))
        self.assertEqual(g.git(self.repo, "rev-parse", "HEAD"), self.bad)

    def test_unknown_known_good_is_unmeasurable(self):
        doc = rb.rollback(self.repo, known_good="no-such-ref", probe=PROBE)
        self.assertEqual((doc["state"], doc["rc"]), ("unmeasurable", 2))

    def test_already_at_known_good_and_failing_is_rc_1_no_action(self):
        g.git(self.repo, "reset", "-q", "--hard", self.good)
        (self.repo / "state.txt").write_text("broken\n")
        g.git(self.repo, "commit", "-q", "-am", "x", check=False)
        head = g.git(self.repo, "rev-parse", "HEAD")
        doc = rb.rollback(self.repo, known_good=head, probe=PROBE)
        self.assertEqual((doc["state"], doc["rc"], doc["action"]), ("failed", 1, "already_at_known_good"), doc)

    def test_a_merge_in_progress_is_refused_and_left_alone(self):
        gd = pathlib.Path(g.git(self.repo, "rev-parse", "--absolute-git-dir"))
        (gd / "MERGE_HEAD").write_text(self.good + "\n")
        doc = rb.rollback(self.repo, known_good=self.good, probe=PROBE)
        self.assertEqual((doc["state"], doc["rc"], doc["action"]), ("unmeasurable", 2, "refused_operation_in_progress"), doc)
        self.assertEqual(g.git(self.repo, "rev-parse", "HEAD"), self.bad)

    def test_not_a_git_checkout_is_unmeasurable(self):
        with tempfile.TemporaryDirectory() as td:
            self.assertEqual(rb.rollback(td, known_good="HEAD", probe=PROBE)["rc"], 2)


class TestUncommittedWorkIsNeverDiscarded(Base):
    def test_an_untracked_file_survives_and_is_backed_up(self):
        (self.repo / "notes.txt").write_text("my work\n")
        doc = rb.rollback(self.repo, known_good=self.good, probe=PROBE)
        self.assertEqual(doc["rc"], 3, doc)
        self.assertEqual((self.repo / "notes.txt").read_text(), "my work\n")
        self.assertTrue(doc["switch"]["backup"], "the dirty paths are copied to a backup directory first")
        self.assertTrue(pathlib.Path(doc["switch"]["backup"], "notes.txt").is_file())

    def test_a_conflicting_local_change_is_stashed_not_dropped(self):
        (self.repo / "state.txt").write_text("my edit of the broken file\n")       # differs between HEAD and the target
        doc = rb.rollback(self.repo, known_good=self.good, probe=PROBE)
        self.assertEqual(doc["rc"], 3, doc)
        self.assertTrue(doc["switch"]["stash"], "git refused --keep, so the work is on the stash list")
        self.assertIn("my edit of the broken file", g.git(self.repo, "stash", "show", "-p", doc["switch"]["stash"]))
        backup_patch = pathlib.Path(doc["switch"]["backup"], "uncommitted.patch").read_text()
        self.assertIn("my edit of the broken file", backup_patch)


class TestCli(Base):
    def test_cli_exit_codes(self):
        base = ["rollback", "--repo", str(self.repo), "--known-good", self.good, "--probe", PROBE, "--json"]
        rc, out, _ = run_cli(base + ["--dry-run"])
        self.assertEqual((rc, json.loads(out)["state"]), (1, "would_roll_back"))
        rc, out, _ = run_cli(base)
        self.assertEqual((rc, json.loads(out)["state"]), (3, "recovered"))
        rc, out, _ = run_cli(base)
        self.assertEqual((rc, json.loads(out)["state"]), (0, "ok"))

    def test_cli_requires_known_good(self):
        rc, _, err = run_cli(["rollback", "--repo", str(self.repo), "--probe", PROBE])
        self.assertEqual(rc, 2)
        self.assertIn("--known-good", err)


if __name__ == "__main__":
    unittest.main()
