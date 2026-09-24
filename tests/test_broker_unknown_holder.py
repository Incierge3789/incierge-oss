#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""A lock whose holder is unknown (for example one git itself created) must not be reclaimed
while git may still own it.

git records no PID in index.lock and can close the file while it still holds the lock (hooks
run with the lock held). Before the fix the package broker called such a lock stale after one
second, and the two standalone copies after the age threshold, which broke a running
`git commit`. The rule now, in all three copies: reclaim only when the lock is older than the
threshold AND no git process is running.
"""
import importlib.util
import os
import pathlib
import sys
import tempfile
import time
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

import incierge.broker.lock as pkg  # noqa: E402


def _load(path, name):
    spec = importlib.util.spec_from_file_location(name, str(path))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


SCRIPT = _load(ROOT / "scripts" / "git_lock_broker.py", "script_broker")
sys.path.insert(0, str(ROOT / "tools" / "git-lock-broker"))
import git_lock_broker.broker as tool  # noqa: E402


def _repo_with_git_lock(td, age_s):
    repo = pathlib.Path(td)
    (repo / ".git").mkdir()
    lock = repo / ".git" / "index.lock"
    lock.write_bytes(b"DIRC\x00\x00\x00\x02binary index written by git, no PID")
    old = time.time() - age_s
    os.utime(lock, (old, old))
    return repo, lock


class _Patch:
    def __init__(self, module, value):
        self.module, self.value = module, value

    def __enter__(self):
        # Works on a module that has no helper yet, so the same tests can be run against the
        # pre-fix code and fail on behaviour rather than on a missing attribute.
        self.saved = getattr(self.module, "git_process_running", None)
        self.module.git_process_running = lambda: self.value

    def __exit__(self, *exc):
        if self.saved is None:
            del self.module.git_process_running
        else:
            self.module.git_process_running = self.saved


class TestPackageBroker(unittest.TestCase):
    def test_git_lock_is_kept_while_git_runs(self):
        """Positive control: an old lock with no PID is not stale while a git process runs."""
        with tempfile.TemporaryDirectory() as td, _Patch(pkg, True):
            repo, _ = _repo_with_git_lock(td, 120)
            self.assertFalse(pkg.GitLockBroker(repo_path=repo).check_lock()["is_stale"])

    def test_young_git_lock_is_kept_even_without_git(self):
        """Positive control: a lock younger than the threshold is not stale (was: stale after 1 s)."""
        with tempfile.TemporaryDirectory() as td, _Patch(pkg, False):
            repo, _ = _repo_with_git_lock(td, 5)
            self.assertFalse(pkg.GitLockBroker(repo_path=repo).check_lock()["is_stale"])

    def test_orphan_is_still_reclaimable(self):
        """Negative control: an old lock with no PID and no git process is still stale."""
        with tempfile.TemporaryDirectory() as td, _Patch(pkg, False):
            repo, _ = _repo_with_git_lock(td, 120)
            self.assertTrue(pkg.GitLockBroker(repo_path=repo).check_lock()["is_stale"])


class TestStandaloneCopies(unittest.TestCase):
    def _check(self, module, cls_name, git_running, expect_reclaimed):
        with tempfile.TemporaryDirectory() as td, _Patch(module, git_running):
            repo, lock = _repo_with_git_lock(td, 120)
            broker = getattr(module, cls_name)(repo_path=repo)
            reclaimed = broker.reclaim_stale_lock_if_needed(lock)
            self.assertEqual(reclaimed, expect_reclaimed)
            self.assertEqual(lock.exists(), not expect_reclaimed)

    def test_script_copy_keeps_lock_while_git_runs(self):
        """Positive control (scripts/git_lock_broker.py)."""
        self._check(SCRIPT, "GitLockBroker", True, False)

    def test_script_copy_reclaims_orphan(self):
        """Negative control (scripts/git_lock_broker.py)."""
        self._check(SCRIPT, "GitLockBroker", False, True)

    def test_tool_copy_keeps_lock_while_git_runs(self):
        """Positive control (tools/git-lock-broker)."""
        self._check(tool, "GitLockBroker", True, False)

    def test_tool_copy_reclaims_orphan(self):
        """Negative control (tools/git-lock-broker)."""
        self._check(tool, "GitLockBroker", False, True)


if __name__ == "__main__":
    unittest.main()
