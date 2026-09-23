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
        """ロックの取得と解放が正常に行われることを検証。"""
        with tempfile.TemporaryDirectory() as td:
            repo = pathlib.Path(td)
            (repo / ".git").mkdir()

            broker = GitLockBroker(repo_path=repo, lock_timeout=2.0)
            status_before = broker.check_lock()
            self.assertFalse(status_before["locked"])

            # 取得
            acquired = broker.acquire()
            self.assertTrue(acquired)
            status_during = broker.check_lock()
            self.assertTrue(status_during["locked"])
            self.assertEqual(status_during["holder_pid"], os.getpid())

            # 解放
            released = broker.release()
            self.assertTrue(released)
            status_after = broker.check_lock()
            self.assertFalse(status_after["locked"])

    def test_context_manager(self):
        """with 構文によるロック取得と自動解放を検証。"""
        with tempfile.TemporaryDirectory() as td:
            repo = pathlib.Path(td)
            (repo / ".git").mkdir()

            broker = GitLockBroker(repo_path=repo, lock_timeout=2.0)
            with broker:
                self.assertTrue(broker.check_lock()["locked"])

            self.assertFalse(broker.check_lock()["locked"])

    def test_stale_lock_recovery_negative_control(self):
        """陰性対照: 死んだプロセスの古いロックが正しく検知・復旧されることを検証。"""
        with tempfile.TemporaryDirectory() as td:
            repo = pathlib.Path(td)
            gitdir = repo / ".git"
            gitdir.mkdir()
            lock_file = gitdir / "index.lock"

            # 存在しない PID (999999) で古いタイムスタンプのロックファイルを作成
            lock_file.write_text("999999\n", encoding="utf-8")
            old_time = 1000000000.0
            os.utime(lock_file, (old_time, old_time))

            broker = GitLockBroker(repo_path=repo, lock_timeout=2.0, stale_threshold=5.0)
            status = broker.check_lock()
            self.assertTrue(status["locked"])
            self.assertTrue(status["is_stale"], "死んだプロセスの古いロックは stale と判定されるべき")

            # 取得時に stale lock が自動復旧されることを検証
            acquired = broker.acquire()
            self.assertTrue(acquired)
            broker.release()


    def test_live_holder_is_never_stale_negative_control(self):
        """陰性対照: 生きている holder の lock は、閾値より古くても stale にせず奪わない (相互排除を守る)。"""
        with tempfile.TemporaryDirectory() as td:
            repo = pathlib.Path(td)
            gitdir = repo / ".git"
            gitdir.mkdir()
            lock_file = gitdir / "index.lock"
            lock_file.write_text(f"{os.getpid()}\n", encoding="utf-8")  # この test process = 生存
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
