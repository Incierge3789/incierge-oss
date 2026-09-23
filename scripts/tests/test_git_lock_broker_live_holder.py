#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Controls for scripts/git_lock_broker.py stale-lock reclaim.

A lock held by a live process must never be reclaimed, however old it is; a lock
left by a dead process must still be reclaimed. Both directions are exercised so
that a reclaimer which never reclaims (or always reclaims) fails.
"""
from __future__ import annotations

import importlib.util
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve().parent
REPO = HERE.parent.parent
_spec = importlib.util.spec_from_file_location("git_lock_broker_script", REPO / "scripts" / "git_lock_broker.py")
_mod = importlib.util.module_from_spec(_spec)
assert _spec and _spec.loader
_spec.loader.exec_module(_mod)
GitLockBroker = _mod.GitLockBroker


class TestLiveHolderReclaim(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="test-live-holder-")
        self.repo = pathlib.Path(self.tmp.name)
        subprocess.run(["git", "init", "-q"], cwd=str(self.repo), check=True)
        self.broker = GitLockBroker(repo_path=self.repo, lock_timeout=0.2, stale_threshold=5.0)

    def tearDown(self):
        self.tmp.cleanup()

    def _old_lock(self, pid: int) -> pathlib.Path:
        lock = self.broker.lock_file
        lock.write_text(f"pid: {pid}\n", encoding="utf-8")
        os.utime(lock, (1000000000.0, 1000000000.0))
        return lock

    def test_live_holder_is_not_reclaimed(self):
        lock = self._old_lock(os.getpid())
        self.assertFalse(self.broker.reclaim_stale_lock_if_needed())
        self.assertTrue(lock.exists(), "live holder's lock must not be unlinked")

    def test_dead_holder_is_reclaimed(self):
        lock = self._old_lock(99999999)
        self.assertTrue(self.broker.reclaim_stale_lock_if_needed())
        self.assertFalse(lock.exists())


if __name__ == "__main__":
    unittest.main()
