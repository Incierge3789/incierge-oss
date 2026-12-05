#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Unit Tests for incierge.broker.lock (GitLockBroker)."""
import os
import pathlib
import sys
import tempfile
import unittest

SRC = pathlib.Path(__file__).resolve().parents[1] / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from incierge.broker.lock import GitLockBroker, LockTimeoutError


class TestGitLockBroker(unittest.TestCase):
    def test_acquire_and_release(self):
        """Verify that a lock is acquired and released correctly."""
        with tempfile.TemporaryDirectory() as td:
            repo = pathlib.Path(td)
            (repo / ".git").mkdir()

            broker = GitLockBroker(repo_path=repo, lock_timeout=2.0)
            status_before = broker.check_lock()
            self.assertFalse(status_before["locked"])

            # Acquire
            acquired = broker.acquire()
            self.assertTrue(acquired)
            status_during = broker.check_lock()
            self.assertTrue(status_during["locked"])
            self.assertEqual(status_during["holder_pid"], os.getpid())

            # Release
            released = broker.release()
            self.assertTrue(released)
            status_after = broker.check_lock()
            self.assertFalse(status_after["locked"])

    def test_context_manager(self):
        """Verify lock acquisition and automatic release via the with statement."""
        with tempfile.TemporaryDirectory() as td:
            repo = pathlib.Path(td)
            (repo / ".git").mkdir()

            broker = GitLockBroker(repo_path=repo, lock_timeout=2.0)
            with broker:
                self.assertTrue(broker.check_lock()["locked"])

            self.assertFalse(broker.check_lock()["locked"])

    def test_stale_lock_recovery_negative_control(self):
        """Negative control: verify that a stale lock held by a dead process is detected and recovered."""
        with tempfile.TemporaryDirectory() as td:
            repo = pathlib.Path(td)
            gitdir = repo / ".git"
            gitdir.mkdir()
            lock_file = gitdir / "index.lock"

            # Create a lock file with an old timestamp and a nonexistent PID (999999)
            lock_file.write_text("999999\n", encoding="utf-8")
            old_time = 1000000000.0
            os.utime(lock_file, (old_time, old_time))

            broker = GitLockBroker(repo_path=repo, lock_timeout=2.0, stale_threshold=5.0)
            status = broker.check_lock()
            self.assertTrue(status["locked"])
            self.assertTrue(status["is_stale"], "a stale lock held by a dead process must be reported as stale")

            # Verify that the stale lock is recovered automatically on acquire
            acquired = broker.acquire()
            self.assertTrue(acquired)
            broker.release()


    def test_live_holder_is_never_stale_negative_control(self):
        """Negative control: a lock held by a live holder is never treated as stale or taken over, even if older than the threshold (mutual exclusion is preserved)."""
        with tempfile.TemporaryDirectory() as td:
            repo = pathlib.Path(td)
            gitdir = repo / ".git"
            gitdir.mkdir()
            lock_file = gitdir / "index.lock"
            lock_file.write_text(f"{os.getpid()}\n", encoding="utf-8")  # this test process is alive
            os.utime(lock_file, (1000000000.0, 1000000000.0))
            broker = GitLockBroker(repo_path=repo, lock_timeout=0.2, stale_threshold=5.0)
            status = broker.check_lock()
            self.assertTrue(status["holder_alive"])
            self.assertFalse(status["is_stale"])
            self.assertTrue(status["long_held"])
            self.assertFalse(broker.break_lock_if_stale())
            self.assertTrue(lock_file.exists(), "live holder's lock must not be unlinked")


if __name__ == "__main__":
    unittest.main()
