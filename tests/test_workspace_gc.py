#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""tests/test_workspace_gc.py - Workspace GC: reclaim finished worktrees, orphan lock files and temporary build areas.

Controls: pass (rc 0: nothing to do, or everything reclaimed, or "not needed"), fail (rc 1: a removal failed, or free
space is still under the waterline after a run) and unmeasurable (rc 2: repo unreadable, root missing, disk usage
unreadable, nothing named). Every filesystem effect happens in temporary directories. A live, a foreign-user
(PermissionError) and an unknown-liveness holder each protect their item; only a positively dead PID is reclaimable.
"""
import contextlib
import io
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

import _gitrepo as gr  # noqa: E402
from incierge import prescription as presc  # noqa: E402
from incierge import workspace_gc as gc  # noqa: E402
from incierge.cli import main  # noqa: E402
from incierge.guard.mcp_server import dispatch_guard_tool, handle_guard_jsonrpc  # noqa: E402

GIB = gc.GIB
NO_CWDS = lambda: ([], True)  # noqa: E731 - no live process has its working directory anywhere in the fixtures
POSIX = os.name != "nt"


def real(p):
    return os.path.realpath(str(p))


def age_tree(path, hours=10.0):
    """Make everything under ``path`` (and ``path`` itself) look ``hours`` old. A platform without
    ``utime(follow_symlinks=False)`` (Windows) is not allowed to turn this into a silent no-op: the result is checked."""
    t = time.time() - hours * 3600
    nofollow = os.utime in os.supports_follow_symlinks

    def touch(p):
        if os.path.islink(p):
            if nofollow:
                os.utime(p, (t, t), follow_symlinks=False)
        else:
            os.utime(p, (t, t))
    for dp, dns, fns in os.walk(str(path)):
        for n in dns + fns:
            try:
                touch(os.path.join(dp, n))
            except OSError:
                pass
        touch(dp)
    if os.lstat(str(path)).st_mtime > t + 60:
        raise AssertionError("age_tree did not age %s" % path)


def dead_pid():
    p = subprocess.Popen([sys.executable, "-c", "pass"])
    p.wait()
    return p.pid


def run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = main(argv)
    return rc, out.getvalue(), err.getvalue()


class Fixture(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.base = pathlib.Path(self._tmp.name)
        self.tmp_root = self.base / "scratch"
        self.tmp_root.mkdir()
        self.wt_dir = self.base / "trees"
        self.wt_dir.mkdir()
        self.repo = gr.make_repo()
        self.addCleanup(lambda: __import__("shutil").rmtree(str(self.repo), ignore_errors=True))

    def add_worktree(self, name, age_h=10.0):
        path = self.wt_dir / name
        gr.git(self.repo, "worktree", "add", "-q", str(path), "-b", name)
        if age_h:
            age_tree(path, age_h)
            admin = pathlib.Path(self.repo) / ".git" / "worktrees" / name
            age_tree(admin, age_h)
        return path

    def check(self, action="run", **kw):
        kw.setdefault("repo", str(self.repo))
        kw.setdefault("tmp_roots", [str(self.tmp_root)])
        kw.setdefault("min_age_s", 3600.0)
        kw.setdefault("cwd_provider", NO_CWDS)
        kw.setdefault("min_free_gb", None)
        return gc.run_check(action, **kw)

    def listed(self):
        return {real(e["path"]) for e in gc.list_worktrees(str(self.repo))}

    def protected_reason(self, doc, path):
        for p in doc["protected"]:
            if real(p["path"]) == real(path):
                return p["reason"]
        return None


# ---------------------------------------------------------------- liveness: the decision under mutation

class TestLiveness(unittest.TestCase):
    def test_own_pid_alive_and_exited_pid_dead(self):
        self.assertEqual(gc.pid_state(os.getpid()), gc.ALIVE)
        self.assertEqual(gc.pid_state(dead_pid()), gc.DEAD)

    def test_unparseable_or_nonpositive_pid_is_unknown(self):
        for bad in (0, -5, "x", None):
            self.assertEqual(gc.pid_state(bad), gc.UNKNOWN)

    def _fake_k32(self, handle, exit_code=None, get_exit_ok=True):
        closed = []

        class K32:
            def OpenProcess(self, access, inherit, pid):
                return handle

            def GetExitCodeProcess(self, h, ref):
                if exit_code is not None:
                    ref._obj.value = exit_code
                return 1 if get_exit_ok else 0

            def CloseHandle(self, h):
                closed.append(h)
                return 1
        return K32(), closed

    def win(self, handle, err=0, exit_code=None, get_exit_ok=True):
        k32, closed = self._fake_k32(handle, exit_code, get_exit_ok)
        return gc._pid_state_windows(4242, kernel32=k32, get_last_error=lambda: err), closed

    def test_windows_no_handle_invalid_parameter_is_dead(self):          # positive control: dead stays dead
        self.assertEqual(self.win(None, err=87)[0], gc.DEAD)

    def test_windows_no_handle_access_denied_is_alive(self):
        self.assertEqual(self.win(None, err=5)[0], gc.ALIVE)

    def test_windows_no_handle_other_error_is_unknown_and_protects(self):  # unmeasurable control
        st = self.win(None, err=1450)[0]
        self.assertEqual(st, gc.UNKNOWN)
        self.assertIs(gc.holder_protects(st), True)
        self.assertEqual(self.win(None, err=0)[0], gc.UNKNOWN)

    def test_windows_exit_code_decides_and_the_handle_is_closed(self):
        st, closed = self.win(1234, exit_code=259)                      # negative control: still active
        self.assertEqual((st, closed), (gc.ALIVE, [1234]))
        st, closed = self.win(1234, exit_code=0)
        self.assertEqual((st, closed), (gc.DEAD, [1234]))
        self.assertEqual(self.win(1234, exit_code=3221225786)[0], gc.DEAD)

    def test_windows_unreadable_exit_code_is_unknown(self):
        st, closed = self.win(1234, get_exit_ok=False)
        self.assertEqual((st, closed), (gc.UNKNOWN, [1234]))

    def test_windows_failing_api_is_unknown(self):
        class Broken:
            def OpenProcess(self, *a):
                raise OSError("no kernel32")
        self.assertEqual(gc._pid_state_windows(4242, kernel32=Broken(), get_last_error=lambda: 0), gc.UNKNOWN)

    def test_age_tree_really_ages(self):
        with tempfile.TemporaryDirectory() as d:
            (pathlib.Path(d) / "sub").mkdir()
            (pathlib.Path(d) / "sub" / "f").write_text("x", encoding="utf-8")
            age_tree(d, 5.0)
            self.assertLess(os.lstat(os.path.join(d, "sub", "f")).st_mtime, time.time() - 4 * 3600)

    @unittest.skipIf(not POSIX, "POSIX os.kill semantics")
    def test_permission_error_is_alive_not_dead(self):
        with mock.patch.object(os, "kill", side_effect=PermissionError):
            self.assertEqual(gc.pid_state(4242), gc.ALIVE)

    @unittest.skipIf(not POSIX, "POSIX os.kill semantics")
    def test_other_oserror_is_unknown(self):
        with mock.patch.object(os, "kill", side_effect=OSError(5, "io")):
            self.assertEqual(gc.pid_state(4242), gc.UNKNOWN)

    def test_only_dead_does_not_protect(self):
        self.assertFalse(gc.holder_protects(gc.DEAD))
        self.assertIs(gc.holder_protects(gc.ALIVE), True)
        self.assertIs(gc.holder_protects(gc.UNKNOWN), True)

    def test_recorded_pid_formats(self):
        with tempfile.TemporaryDirectory() as d:
            def rec(text):
                p = os.path.join(d, "f")
                with open(p, "w") as fh:
                    fh.write(text)
                return gc.read_recorded_pid(p)
            self.assertEqual(rec("123\n"), (123, True))
            self.assertEqual(rec("456@somehost\n"), (456, True))
            self.assertEqual(rec('{"pid": 789}'), (789, True))
            self.assertEqual(rec("pid=12\n"), (12, True))
            self.assertEqual(rec("# generated by a tool\n"), (None, True))
            self.assertEqual(rec("x" * 400), (None, True))
            self.assertEqual(gc.read_recorded_pid(os.path.join(d, "absent")), (None, False))


# ---------------------------------------------------------------- orphan lock files

class TestLocks(Fixture):
    def lock(self, content, name="job.lock", age_h=10.0):
        p = self.tmp_root / name
        p.write_text(content, encoding="utf-8")
        age_tree(self.tmp_root, age_h)
        return p

    def test_dead_pid_orphan_lock_is_removed(self):
        p = self.lock("%d\n" % dead_pid())
        doc = self.check("run", repo=None)
        self.assertEqual(doc["rc"], 0)
        self.assertEqual(doc["result"], "pass")
        self.assertIs(p.exists(), False)
        self.assertEqual([r["kind"] for r in doc["removed"]], ["lock"])

    def test_plan_lists_but_never_deletes(self):
        p = self.lock("%d\n" % dead_pid())
        doc = self.check("plan", repo=None)
        self.assertEqual(doc["rc"], 0)
        self.assertEqual([c["kind"] for c in doc["candidates"]], ["lock"])
        self.assertIs(p.exists(), True)
        self.assertEqual(doc["removed"], [])

    def test_live_pid_lock_is_not_removed(self):
        p = self.lock("%d\n" % os.getpid())
        doc = self.check("run", repo=None)
        self.assertEqual(doc["rc"], 0)
        self.assertIs(p.exists(), True)
        self.assertIn("live_holder", self.protected_reason(doc, p))

    @unittest.skipIf(not POSIX, "POSIX os.kill semantics")
    def test_permission_error_pid_lock_is_not_removed(self):
        p = self.lock("424242\n")
        with mock.patch.object(os, "kill", side_effect=PermissionError):
            doc = self.check("run", repo=None)
        self.assertIs(p.exists(), True)
        self.assertIn("alive", self.protected_reason(doc, p))

    @unittest.skipIf(not POSIX, "POSIX os.kill semantics")
    def test_unknown_liveness_lock_is_not_removed(self):
        p = self.lock("424242\n")
        with mock.patch.object(os, "kill", side_effect=OSError(5, "io")):
            doc = self.check("run", repo=None)
        self.assertIs(p.exists(), True)
        self.assertIn("unknown", self.protected_reason(doc, p))

    def test_lock_without_recorded_pid_is_protected(self):
        p = self.lock("")
        doc = self.check("run", repo=None)
        self.assertIs(p.exists(), True)
        self.assertIn("holder_unknown", self.protected_reason(doc, p))

    def test_recent_dead_pid_lock_is_kept(self):
        p = self.lock("%d\n" % dead_pid(), age_h=0.0)
        doc = self.check("run", repo=None)
        self.assertIs(p.exists(), True)
        self.assertIn("too_recent", self.protected_reason(doc, p))

    def test_manifest_lock_files_are_ignored(self):
        p = self.lock("1\n", name="Cargo.lock")
        doc = self.check("plan", repo=None)
        self.assertEqual(doc["candidates"], [])
        self.assertIsNone(self.protected_reason(doc, p))


# ---------------------------------------------------------------- git worktrees

class TestWorktrees(Fixture):
    def test_clean_old_worktree_is_removed(self):
        wt = self.add_worktree("done")
        self.assertIn(real(wt), self.listed())
        doc = self.check("run")
        self.assertEqual(doc["rc"], 0)
        self.assertIs(wt.exists(), False)
        self.assertNotIn(real(wt), self.listed())
        self.assertEqual([r["kind"] for r in doc["removed"]], ["worktree"])
        self.assertIn(real(self.repo), self.listed())

    def test_plan_leaves_the_worktree(self):
        wt = self.add_worktree("done")
        doc = self.check("plan")
        self.assertEqual(doc["rc"], 0)
        self.assertEqual([c["kind"] for c in doc["candidates"]], ["worktree"])
        self.assertIs(wt.exists(), True)

    def test_dirty_worktree_is_not_removed(self):
        wt = self.add_worktree("busy")
        (wt / "scratch.txt").write_text("unsaved\n", encoding="utf-8")
        age_tree(wt)
        doc = self.check("run")
        self.assertEqual(doc["rc"], 0)
        self.assertIs(wt.exists(), True)
        self.assertIn("dirty", self.protected_reason(doc, wt))

    def test_modified_tracked_file_is_not_removed(self):
        wt = self.add_worktree("edited")
        (wt / "README.md").write_text("changed\n", encoding="utf-8")
        age_tree(wt)
        doc = self.check("run")
        self.assertIs(wt.exists(), True)
        self.assertIn("dirty", self.protected_reason(doc, wt))

    def test_recent_worktree_is_not_removed(self):
        wt = self.add_worktree("fresh", age_h=0.0)
        doc = self.check("run")
        self.assertIs(wt.exists(), True)
        self.assertIn("too_recent", self.protected_reason(doc, wt))

    def test_locked_worktree_is_not_removed(self):
        wt = self.add_worktree("pinned")
        gr.git(self.repo, "worktree", "lock", str(wt))
        doc = self.check("run")
        self.assertIs(wt.exists(), True)
        self.assertIn("locked", self.protected_reason(doc, wt))

    def test_live_pid_file_in_worktree_protects_it(self):
        wt = self.add_worktree("held")
        (wt / "agent.pid").write_text("%d\n" % os.getpid(), encoding="utf-8")
        age_tree(wt)
        doc = self.check("run")
        self.assertIs(wt.exists(), True)
        self.assertIn("live_holder", self.protected_reason(doc, wt))

    @unittest.skipIf(not POSIX, "POSIX os.kill semantics")
    def test_permission_error_pid_in_worktree_protects_it(self):
        wt = self.add_worktree("foreignheld")
        (wt / "agent.pid").write_text("424242\n", encoding="utf-8")
        age_tree(wt)
        with mock.patch.object(os, "kill", side_effect=PermissionError):
            doc = self.check("run")
        self.assertIs(wt.exists(), True)
        self.assertIn("alive", self.protected_reason(doc, wt))

    def test_dead_pid_file_in_worktree_does_not_protect_it(self):
        wt = self.add_worktree("released")
        (wt / "agent.pid").write_text("%d\n" % dead_pid(), encoding="utf-8")
        gr.git(self.repo, "-C", str(wt), "status", "--porcelain")
        (wt / ".gitignore").write_text("agent.pid\n", encoding="utf-8")
        gr.git(wt, "add", ".gitignore")
        gr.git(wt, "commit", "-q", "-m", "ignore pid file")
        age_tree(wt)
        age_tree(pathlib.Path(self.repo) / ".git" / "worktrees" / "released")
        doc = self.check("run")
        self.assertEqual(doc["rc"], 0)
        self.assertIs(wt.exists(), False)

    def test_process_working_directory_inside_protects_it(self):
        wt = self.add_worktree("cwdheld")
        doc = self.check("run", cwd_provider=lambda: ([str(wt / "sub")], True))
        self.assertIs(wt.exists(), True)
        self.assertIn("working directory", self.protected_reason(doc, wt))

    def test_current_directory_is_not_removed(self):
        wt = self.add_worktree("here")
        old = os.getcwd()
        os.chdir(str(wt))
        try:
            doc = self.check("run")
        finally:
            os.chdir(old)
        self.assertIs(wt.exists(), True)
        self.assertEqual(self.protected_reason(doc, wt), "current_directory")

    def test_main_tree_is_never_a_candidate(self):
        doc = self.check("plan")
        self.assertEqual(doc["candidates"], [])
        self.assertTrue(self.repo.exists())

    def test_registered_but_missing_worktree_is_pruned(self):
        wt = self.add_worktree("gone")
        __import__("shutil").rmtree(str(wt))
        self.assertIn(real(wt), self.listed())
        doc = self.check("run")
        self.assertEqual(doc["rc"], 0)
        self.assertEqual([r["kind"] for r in doc["removed"]], ["worktree_missing"])
        self.assertNotIn(real(wt), self.listed())

    def test_detached_head_with_unreferenced_commit_is_not_removed(self):
        path = self.wt_dir / "detached"
        gr.git(self.repo, "worktree", "add", "-q", "--detach", str(path))
        (path / "new.txt").write_text("x\n", encoding="utf-8")
        gr.git(path, "add", "new.txt")
        gr.git(path, "commit", "-q", "-m", "only here")
        age_tree(path)
        age_tree(pathlib.Path(self.repo) / ".git" / "worktrees" / "detached")
        doc = self.check("run")
        self.assertIs(path.exists(), True)
        self.assertIn("detached_head_unreferenced", self.protected_reason(doc, path))

    def test_largest_is_removed_first(self):
        small = self.add_worktree("small")
        big = self.add_worktree("big")
        (big / "ignored.bin").write_bytes(b"0" * 300000)
        # an ignored (not untracked) payload keeps the tree clean while making it the larger one
        with open(str(self.repo / ".git" / "info" / "exclude"), "a", encoding="utf-8") as fh:
            fh.write("ignored.bin\n")
        age_tree(big)
        doc = self.check("run")
        self.assertEqual([real(r["path"]) for r in doc["removed"]], [real(big), real(small)])


# ---------------------------------------------------------------- temporary build areas

class TestAreas(Fixture):
    def area(self, rel, files=None, age_h=10.0):
        d = self.tmp_root / rel
        d.mkdir(parents=True)
        for name, text in (files or {"data.bin": "x" * 1000}).items():
            (d / name).write_text(text, encoding="utf-8")
        age_tree(self.tmp_root / rel.split("/")[0], age_h)
        return d

    def test_pytest_area_is_removed(self):
        d = self.area("pytest-of-someone/pytest-0")
        top = self.tmp_root / "pytest-of-someone"
        doc = self.check("run", repo=None)
        self.assertEqual(doc["rc"], 0)
        self.assertIs(top.exists(), False)
        self.assertIs(d.exists(), False)

    def test_cargo_target_with_marker_is_removed_without_marker_kept(self):
        marked = self.area("proj/target", {"CACHEDIR.TAG": "Signature: 8a477f597d28d172789f06886806bc55\n", "o.rlib": "x" * 500})
        plain = self.area("other/target", {"o.rlib": "x" * 500})
        doc = self.check("run", repo=None)
        self.assertEqual(doc["rc"], 0)
        self.assertIs(marked.exists(), False)
        self.assertIs(plain.exists(), True)

    def test_tmp_suffix_dir_is_removed(self):
        d = self.area("build123.tmp")
        self.check("run", repo=None)
        self.assertIs(d.exists(), False)

    def test_live_pid_lock_inside_protects_the_area(self):
        d = self.area("pytest-of-me/pytest-1", {".lock": "%d\n" % os.getpid(), "x": "y"})
        doc = self.check("run", repo=None)
        self.assertIs(d.exists(), True)
        self.assertIn("live_holder", self.protected_reason(doc, self.tmp_root / "pytest-of-me"))

    def test_dead_pid_lock_inside_does_not_protect_the_area(self):
        d = self.area("pytest-of-me/pytest-1", {".lock": "%d\n" % dead_pid(), "x": "y"})
        self.check("run", repo=None)
        self.assertIs(d.exists(), False)

    def test_recent_area_is_kept(self):
        d = self.area("pytest-of-me", age_h=0.0)
        doc = self.check("run", repo=None)
        self.assertIs(d.exists(), True)
        self.assertIn("too_recent", self.protected_reason(doc, d))

    def test_process_working_directory_inside_protects_the_area(self):
        d = self.area("pytest-of-me")
        doc = self.check("run", repo=None, cwd_provider=lambda: ([str(d / "pytest-0")], True))
        self.assertIs(d.exists(), True)
        self.assertIn("working directory", self.protected_reason(doc, d))

    def test_nothing_outside_the_named_roots_is_touched(self):
        outside = self.base / "elsewhere" / "pytest-of-me"
        outside.mkdir(parents=True)
        (outside / "x").write_text("y", encoding="utf-8")
        age_tree(outside)
        self.area("pytest-of-me")
        self.check("run", repo=None)
        self.assertIs(outside.exists(), True)

    @unittest.skipIf(not POSIX, "symlinks need no privilege on POSIX only")
    def test_symlink_is_never_followed_out_of_the_root(self):
        target = self.base / "precious"
        target.mkdir()
        (target / "keep.txt").write_text("keep", encoding="utf-8")
        link = self.tmp_root / "pytest-of-link"
        os.symlink(str(target), str(link))
        doc = self.check("run", repo=None)
        self.assertIs((target / "keep.txt").exists(), True)
        self.assertEqual(self.protected_reason(doc, link), "symlink")

    @unittest.skipIf(not POSIX, "symlinks need no privilege on POSIX only")
    def test_symlink_inside_an_area_is_removed_as_a_link_only(self):
        target = self.base / "precious2"
        target.mkdir()
        (target / "keep.txt").write_text("keep", encoding="utf-8")
        d = self.area("pytest-of-me")
        os.symlink(str(target), str(d / "escape"))
        age_tree(d)
        self.check("run", repo=None)
        self.assertIs(d.exists(), False)
        self.assertIs((target / "keep.txt").exists(), True)


# ---------------------------------------------------------------- --if-needed

class TestIfNeeded(Fixture):
    def setUp(self):
        super().setUp()
        self.area = self.tmp_root / "pytest-of-me"
        self.area.mkdir()
        (self.area / "x").write_text("y" * 100, encoding="utf-8")
        age_tree(self.area)
        self.state = str(self.base / "state.json")

    def free(self):
        return gc.free_space(str(self.tmp_root))[0]

    def test_above_waterline_does_nothing_and_does_not_scan(self):
        with mock.patch.object(gc, "build_plan", side_effect=AssertionError("scanned")):
            doc = gc.run_check("run", None, [str(self.tmp_root)], 3600.0, if_needed=True, min_free_gb=0.000001,
                               state=self.state, cwd_provider=NO_CWDS)
        self.assertEqual(doc["rc"], 0)
        self.assertIs(doc["needed"], False)
        self.assertEqual(doc["note"], "not needed")
        self.assertIs(self.area.exists(), True)

    def test_below_waterline_acts(self):
        doc = gc.run_check("run", None, [str(self.tmp_root)], 3600.0, if_needed=True, min_free_gb=1e9,
                           state=self.state, cwd_provider=NO_CWDS)
        self.assertIs(doc["needed"], True)
        self.assertIn("below_waterline_gb", doc["reasons"])
        self.assertIs(self.area.exists(), False)
        # still under a waterline no deletion can lift: the run reports a fail
        self.assertEqual(doc["rc"], 1)
        self.assertIs(doc["still_under_waterline"], True)

    def test_below_percentage_waterline_acts(self):
        doc = gc.run_check("run", None, [str(self.tmp_root)], 3600.0, if_needed=True, min_free_gb=None, min_free_pct=101.0,
                           state=self.state, cwd_provider=NO_CWDS)
        self.assertIn("below_waterline_pct", doc["reasons"])
        self.assertIs(self.area.exists(), False)

    def test_a_drop_since_the_last_sample_acts(self):
        pathlib.Path(self.state).write_text(json.dumps({"free_bytes": self.free() + 50 * GIB}), encoding="utf-8")
        doc = gc.run_check("run", None, [str(self.tmp_root)], 3600.0, if_needed=True, min_free_gb=0.000001, drop_gb=5.0,
                           state=self.state, cwd_provider=NO_CWDS)
        self.assertEqual(doc["reasons"], ["free_space_dropped"])
        self.assertIs(self.area.exists(), False)
        self.assertEqual(doc["rc"], 0)

    def test_a_small_drop_does_not_act(self):
        pathlib.Path(self.state).write_text(json.dumps({"free_bytes": self.free() + 1 * 1024 * 1024}), encoding="utf-8")
        doc = gc.run_check("run", None, [str(self.tmp_root)], 3600.0, if_needed=True, min_free_gb=0.000001, drop_gb=5.0,
                           state=self.state, cwd_provider=NO_CWDS)
        self.assertIs(doc["needed"], False)
        self.assertIs(self.area.exists(), True)

    def test_a_rise_in_free_space_does_not_act(self):
        pathlib.Path(self.state).write_text(json.dumps({"free_bytes": max(0, self.free() - 50 * GIB)}), encoding="utf-8")
        doc = gc.run_check("run", None, [str(self.tmp_root)], 3600.0, if_needed=True, min_free_gb=0.000001,
                           state=self.state, cwd_provider=NO_CWDS)
        self.assertIs(doc["needed"], False)

    def test_run_records_a_sample_even_when_not_needed_and_plan_does_not(self):
        gc.run_check("plan", None, [str(self.tmp_root)], 3600.0, if_needed=True, min_free_gb=0.000001, state=self.state, cwd_provider=NO_CWDS)
        self.assertIs(os.path.exists(self.state), False)
        gc.run_check("run", None, [str(self.tmp_root)], 3600.0, if_needed=True, min_free_gb=0.000001, state=self.state, cwd_provider=NO_CWDS)
        saved = json.loads(pathlib.Path(self.state).read_text(encoding="utf-8"))
        self.assertIsInstance(saved["free_bytes"], int)
        self.assertGreater(saved["free_bytes"], 0)

    def test_default_state_lives_under_the_first_tmp_root(self):
        gc.run_check("run", None, [str(self.tmp_root)], 3600.0, if_needed=True, min_free_gb=0.000001, cwd_provider=NO_CWDS)
        self.assertIs(os.path.exists(os.path.join(str(self.tmp_root), gc.STATE_NAME)), True)

    def test_corrupt_state_is_reported_and_replaced(self):
        pathlib.Path(self.state).write_text("not json", encoding="utf-8")
        doc = gc.run_check("run", None, [str(self.tmp_root)], 3600.0, if_needed=True, min_free_gb=0.000001, state=self.state, cwd_provider=NO_CWDS)
        self.assertEqual(doc["state"]["status"], "unreadable")
        self.assertIsInstance(json.loads(pathlib.Path(self.state).read_text(encoding="utf-8"))["free_bytes"], int)

    def test_decide_needed_unit(self):
        self.assertEqual(gc.decide_needed(20 * GIB, 100 * GIB, None, 10, None, 5), [])
        self.assertEqual(gc.decide_needed(9 * GIB, 100 * GIB, None, 10, None, 5), ["below_waterline_gb"])
        self.assertEqual(gc.decide_needed(20 * GIB, 100 * GIB, 30 * GIB, 10, None, 5), ["free_space_dropped"])
        self.assertEqual(gc.decide_needed(20 * GIB, 100 * GIB, 24 * GIB, 10, None, 5), [])
        self.assertEqual(gc.decide_needed(5 * GIB, 100 * GIB, None, None, 10.0, 5), ["below_waterline_pct"])


# ---------------------------------------------------------------- fail and unmeasurable

class TestVerdicts(Fixture):
    def test_nothing_to_do_is_a_pass(self):
        doc = self.check("run")
        self.assertEqual((doc["rc"], doc["result"]), (0, "pass"))

    def test_a_failed_removal_is_rc_1(self):
        p = self.tmp_root / "job.lock"
        p.write_text("%d\n" % dead_pid(), encoding="utf-8")
        age_tree(self.tmp_root)
        with mock.patch.object(gc, "_remove_one", return_value="boom"):
            doc = self.check("run", repo=None)
        self.assertEqual(doc["rc"], 1)
        self.assertEqual(doc["result"], "fail")
        self.assertEqual(doc["failed"][0]["why"], "boom")
        self.assertIs(p.exists(), True)

    def test_a_failed_worktree_prune_is_rc_1(self):
        wt = self.add_worktree("gone")
        __import__("shutil").rmtree(str(wt))
        real_git = gc._git

        def fake(args, **kw):
            if "prune" in args:
                return subprocess.CompletedProcess(args, 1, "", "refused")
            return real_git(args, **kw)
        with mock.patch.object(gc, "_git", side_effect=fake):
            doc = self.check("run")
        self.assertEqual(doc["rc"], 1)
        self.assertIs(doc["failed"][0]["kind"] == "worktree_missing", True)

    def test_a_removal_that_fails_for_real_is_rc_1(self):
        wt = self.add_worktree("stuck")
        real_git = gc._git

        def fake(args, **kw):
            if "remove" in args:
                return subprocess.CompletedProcess(args, 1, "", "contains modified files")
            return real_git(args, **kw)
        with mock.patch.object(gc, "_git", side_effect=fake):
            doc = self.check("run")
        self.assertEqual(doc["rc"], 1)
        self.assertIs(wt.exists(), True)

    def test_a_holder_that_appears_after_the_scan_is_respected(self):
        d = self.tmp_root / "pytest-of-me"
        d.mkdir()
        (d / "x").write_text("y", encoding="utf-8")
        age_tree(d)
        plan = gc.build_plan(None, [str(self.tmp_root)], 3600.0, cwd_provider=NO_CWDS)
        self.assertEqual(len(plan["candidates"]), 1)
        (d / ".lock").write_text("%d\n" % os.getpid(), encoding="utf-8")
        res = gc.execute_plan(plan)
        self.assertEqual(res["removed"], [])
        self.assertIs(d.exists(), True)
        self.assertIn("rechecked", res["protected"][-1]["reason"])

    def test_not_a_repository_is_rc_2(self):
        doc = self.check("plan", repo=str(self.base))
        self.assertEqual((doc["rc"], doc["result"]), (2, "unmeasurable"))

    def test_missing_repo_directory_is_rc_2(self):
        doc = self.check("plan", repo=str(self.base / "nope"))
        self.assertEqual(doc["rc"], 2)

    def test_missing_tmp_root_is_rc_2(self):
        doc = self.check("run", repo=None, tmp_roots=[str(self.base / "nope")])
        self.assertEqual(doc["rc"], 2)

    def test_build_plan_raises_when_nothing_is_named_or_the_root_is_absent(self):
        with self.assertRaises(gc.GcUnmeasurable):
            gc.build_plan(None, [])
        with self.assertRaises(gc.GcUnmeasurable):
            gc.build_plan(None, [str(self.base / "nope")])

    def test_nothing_named_is_rc_2(self):
        doc = self.check("plan", repo=None, tmp_roots=[])
        self.assertEqual(doc["rc"], 2)

    def test_unreadable_disk_usage_is_rc_2(self):
        with mock.patch.object(gc.shutil, "disk_usage", side_effect=OSError("gone")):
            doc = self.check("run", repo=None)
        self.assertEqual((doc["rc"], doc["result"]), (2, "unmeasurable"))

    def test_unmeasurable_is_never_a_pass_in_the_prescription(self):
        doc = self.check("plan", repo=str(self.base))
        p = gc.from_workspace_gc(doc)
        self.assertEqual((p["rc"], p["result"]), (2, "unmeasurable"))


# ---------------------------------------------------------------- the CLI and the Guard MCP tool

class TestCli(Fixture):
    def test_json_run_and_rc(self):
        p = self.tmp_root / "job.lock"
        p.write_text("%d\n" % dead_pid(), encoding="utf-8")
        age_tree(self.tmp_root)
        rc, out, _ = run_cli(["workspace-gc", "run", "--tmp-root", str(self.tmp_root), "--min-age", "1h", "--json"])
        self.assertEqual(rc, 0)
        doc = json.loads(out)
        self.assertEqual(doc["result"], "pass")
        self.assertEqual(len(doc["removed"]), 1)
        self.assertIs(p.exists(), False)

    def test_plan_text_names_the_candidate_and_deletes_nothing(self):
        p = self.tmp_root / "job.lock"
        p.write_text("%d\n" % dead_pid(), encoding="utf-8")
        age_tree(self.tmp_root)
        rc, out, _ = run_cli(["workspace-gc", "plan", "--tmp-root", str(self.tmp_root), "--min-age", "1h"])
        self.assertEqual(rc, 0)
        self.assertIn("would remove lock", out)
        self.assertIs(p.exists(), True)

    def test_if_needed_not_needed_text(self):
        rc, out, _ = run_cli(["workspace-gc", "run", "--tmp-root", str(self.tmp_root), "--if-needed", "--min-free-gb", "0.000001"])
        self.assertEqual(rc, 0)
        self.assertIn("not needed", out)

    def test_bad_min_age_is_rc_2(self):
        rc, out, _ = run_cli(["workspace-gc", "plan", "--tmp-root", str(self.tmp_root), "--min-age", "soon", "--json"])
        self.assertEqual(rc, 2)
        self.assertEqual(json.loads(out)["result"], "unmeasurable")

    def test_unreadable_repo_is_rc_2_not_a_pass(self):
        rc, _, _ = run_cli(["workspace-gc", "plan", "--repo", str(self.base)])
        self.assertEqual(rc, 2)

    def test_prescription_pass_fail_unmeasurable_within_300_tokens(self):
        rc, out, _ = run_cli(["workspace-gc", "plan", "--tmp-root", str(self.tmp_root), "--prescription"])
        p = json.loads(out)
        self.assertEqual((rc, p["result"], p["rc"]), (0, "pass", 0))
        self.assertLessEqual(presc.estimate_tokens(p), presc.MAX_TOKENS)
        rc, out, _ = run_cli(["workspace-gc", "plan", "--repo", str(self.base), "--prescription"])
        p = json.loads(out)
        self.assertEqual((rc, p["result"], p["failed_check"]), (2, "unmeasurable", "workspace_gc.plan"))
        self.assertLessEqual(presc.estimate_tokens(p), presc.MAX_TOKENS)
        lock = self.tmp_root / "job.lock"
        lock.write_text("%d\n" % dead_pid(), encoding="utf-8")
        age_tree(self.tmp_root)
        with mock.patch.object(gc, "_remove_one", return_value="boom"):
            rc, out, _ = run_cli(["workspace-gc", "run", "--tmp-root", str(self.tmp_root), "--min-age", "1h", "--prescription"])
        p = json.loads(out)
        self.assertEqual((rc, p["result"], p["failed_check"]), (1, "fail", "workspace_gc.run"))
        self.assertEqual(len(p["changed_paths"]), 1)
        self.assertLessEqual(presc.estimate_tokens(p), presc.MAX_TOKENS)


class TestMcpTool(Fixture):
    def test_plan_tool_lists_and_never_deletes(self):
        p = self.tmp_root / "job.lock"
        p.write_text("%d\n" % dead_pid(), encoding="utf-8")
        age_tree(self.tmp_root)
        out = dispatch_guard_tool(pathlib.Path(self.repo), "incierge_workspace_gc_plan",
                                  {"tmp_roots": [str(self.tmp_root)], "min_age": "1h", "repo": str(self.repo)})
        self.assertIs(out["isError"], False)
        self.assertEqual(out["result"]["action"], "plan")
        self.assertEqual([c["kind"] for c in out["result"]["candidates"]], ["lock"])
        self.assertIs(p.exists(), True)

    def test_plan_tool_unmeasurable_is_an_error_with_an_unmeasurable_prescription(self):
        resp = handle_guard_jsonrpc(pathlib.Path(self.base), {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
            "name": "incierge_workspace_gc_plan", "arguments": {"repo": str(self.base)}}})
        self.assertIs(resp["result"]["isError"], True)
        body = json.loads(resp["result"]["content"][0]["text"])
        self.assertEqual(body["prescription"]["result"], "unmeasurable")
        self.assertEqual(body["prescription"]["rc"], 2)

    def test_the_tool_is_listed_and_has_no_delete_path(self):
        from incierge.guard.mcp_server import GUARD_TOOLS_SCHEMA
        names = [t["name"] for t in GUARD_TOOLS_SCHEMA]
        self.assertIn("incierge_workspace_gc_plan", names)
        src = (SRC / "incierge" / "guard" / "mcp_server.py").read_text(encoding="utf-8")
        block = src[src.index('tool_name == "incierge_workspace_gc_plan"'):]
        block = block[:block.index("raise KeyError")]
        self.assertNotIn('"run"', block)


if __name__ == "__main__":
    unittest.main()
