# tools/git-lock-broker/tests/test_broker.py
from __future__ import annotations

import os
from pathlib import Path
import subprocess
import tempfile
import time
import unittest

from git_lock_broker.broker import GitLockBroker, LockTimeoutError


class TestGitLockBroker(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory(prefix="test-git-lock-")
        self.repo = Path(self.tmpdir.name)
        # Initialize a real git repo
        subprocess.run(["git", "init", "-b", "main"], cwd=str(self.repo), check=True, capture_output=True)
        subprocess.run(["git", "config", "user.name", "Test Agent"], cwd=str(self.repo), check=True)
        subprocess.run(["git", "config", "user.email", "agent@example.com"], cwd=str(self.repo), check=True)
        self.broker = GitLockBroker(repo_path=self.repo, lock_timeout=2.0, stale_threshold=5.0, poll_interval=0.02)

    def tearDown(self):
        self.tmpdir.cleanup()

    def test_pid_liveness(self):
        # Current process is alive
        self.assertTrue(GitLockBroker.is_pid_alive(os.getpid()))
        # PID 99999999 does not exist on macOS/Linux
        self.assertFalse(GitLockBroker.is_pid_alive(99999999))
        self.assertFalse(GitLockBroker.is_pid_alive(-1))
        self.assertFalse(GitLockBroker.is_pid_alive(0))

    def test_acquire_and_release(self):
        self.assertFalse(self.broker.lock_file.exists())
        self.assertTrue(self.broker.acquire(timeout=1.0))
        self.assertTrue(self.broker.lock_file.exists())
        
        # Verify broker signature in lockfile
        content = self.broker.lock_file.read_text()
        self.assertIn(f"pid={os.getpid()}", content)
        self.assertIn("broker=git-lock-broker", content)

        self.broker.release()
        self.assertFalse(self.broker.lock_file.exists())

    def test_context_manager(self):
        self.assertFalse(self.broker.lock_file.exists())
        with self.broker:
            self.assertTrue(self.broker.lock_file.exists())
        self.assertFalse(self.broker.lock_file.exists())

    def test_reclaim_dead_pid_stale_lock(self):
        # Synthesize an orphaned lock from a dead process
        dead_pid = 99999998
        self.broker.lock_file.write_text(f"pid={dead_pid}\ntime={time.time()}\n")
        self.assertTrue(self.broker.lock_file.exists())

        # Broker should detect dead PID and reclaim immediately
        self.assertTrue(self.broker.acquire(timeout=1.0))
        self.assertTrue(self.broker.lock_file.exists())
        # The new lock must belong to this process, not the dead PID
        self.assertIn(f"pid={os.getpid()}", self.broker.lock_file.read_text())
        self.broker.release()

    def test_reclaim_aged_stale_lock_without_pid(self):
        # Synthesize an unadorned lockfile aged 100 seconds ago
        self.broker.lock_file.write_bytes(b"\0" * 32)
        old_time = time.time() - 100.0
        os.utime(str(self.broker.lock_file), (old_time, old_time))

        self.assertTrue(self.broker.acquire(timeout=1.0))
        self.assertTrue(self.broker.lock_file.exists())
        self.assertIn(f"pid={os.getpid()}", self.broker.lock_file.read_text())
        self.broker.release()

    def test_live_pid_lock_is_not_reclaimed(self):
        # Create lock belonging to current process
        self.broker.lock_file.write_text(f"pid={os.getpid()}\ntime={time.time()}\n")

        # A second broker with very short timeout should fail closed without unlinking our lock
        other_broker = GitLockBroker(repo_path=self.repo, lock_timeout=0.1, stale_threshold=60.0, poll_interval=0.02)
        with self.assertRaises(LockTimeoutError):
            other_broker.acquire()

        # The original lock held by live process MUST still exist
        self.assertTrue(self.broker.lock_file.exists())
        self.broker.lock_file.unlink()

    def test_run_command_transparent(self):
        # Stage a test file
        test_file = self.repo / "hello.txt"
        test_file.write_text("hello world")

        res_add = self.broker.run_command(["git", "add", "hello.txt"])
        self.assertEqual(res_add.returncode, 0)

        res_commit = self.broker.run_command(["git", "commit", "-m", "initial commit"])
        self.assertEqual(res_commit.returncode, 0)

        # Verify commit exists
        log = subprocess.run(["git", "log", "-1", "--oneline"], cwd=str(self.repo), capture_output=True, text=True)
        self.assertIn("initial commit", log.stdout)


    def test_live_holder_is_never_reclaimed_negative_control(self):
        """A live holder's lock is not reclaimed however old it is; a dead holder's lock still is."""
        lock = self.broker.lock_file
        lock.parent.mkdir(parents=True, exist_ok=True)
        lock.write_text(f"pid: {os.getpid()}\n", encoding="utf-8")
        os.utime(lock, (1000000000.0, 1000000000.0))
        self.assertFalse(self.broker.reclaim_stale_lock_if_needed())
        self.assertTrue(lock.exists(), "live holder's lock must not be unlinked")
        lock.write_text("pid: 99999999\n", encoding="utf-8")
        os.utime(lock, (1000000000.0, 1000000000.0))
        self.assertTrue(self.broker.reclaim_stale_lock_if_needed())
        self.assertFalse(lock.exists())


if __name__ == "__main__":
    unittest.main()
