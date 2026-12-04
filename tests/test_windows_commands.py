#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Commands split with the rules of the OS they run on, and patches carried byte for byte.

The Windows CI job failed 32 tests because a check / probe / runner command such as
``C:\\hostedtoolcache\\...\\python.exe -c "..."`` was split with POSIX shell rules, which read each backslash as an
escape, so the program could not start. These tests drive the Windows path on any OS through the single seam
(``windows=True`` / ``quarantine._on_windows``) and keep a POSIX-rules negative control beside each positive one."""
import os
import pathlib
import shlex
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock

import importlib.util  # noqa: E402


def _load_helper():
    """Load the sibling test helper by path (it puts src/ on sys.path and isolates git from the host's config)."""
    spec = importlib.util.spec_from_file_location("_gitrepo", str(pathlib.Path(__file__).resolve().parent / "_gitrepo.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


g = _load_helper()
from incierge import quarantine as q  # noqa: E402

WIN_PY = r"C:\hostedtoolcache\windows\Python\3.12.10\x64\python.exe"
CI_CHECK = WIN_PY + ' -c "print(\'ran 1 check\')"'


class TestSplitWindows(unittest.TestCase):
    def test_the_ci_command_keeps_its_backslashes(self):
        self.assertEqual(q.split_command(CI_CHECK, windows=True), [WIN_PY, "-c", "print('ran 1 check')"])

    def test_posix_rules_break_the_same_command(self):
        # negative control: this is the defect the Windows rules fix
        argv = q.split_command(CI_CHECK, windows=False)
        self.assertNotEqual(argv[0], WIN_PY)
        self.assertNotIn("\\", argv[0])

    def test_posix_rules_are_unchanged_on_posix(self):
        cmd = "python3 -c 'print(1)' \"a b\" c\\ d"
        self.assertEqual(q.split_command(cmd, windows=False), shlex.split(cmd))

    def test_backslash_rules_before_a_quote(self):
        self.assertEqual(q.split_command(r'a\\"b c"', windows=True), ["a\\b c"])          # 2n -> n, quote opens
        self.assertEqual(q.split_command(r'a\"b', windows=True), ['a"b'])                 # 2n+1 -> literal quote
        self.assertEqual(q.split_command(r'C:\dir\ x', windows=True), ["C:\\dir\\", "x"])  # not before a quote
        self.assertEqual(q.split_command('"a""b"', windows=True), ['a"b'])                # "" inside quotes
        self.assertEqual(q.split_command("'a b'", windows=True), ["'a", "b'"])            # single quotes are ordinary

    def test_an_unclosed_quote_is_an_error_not_a_guess(self):
        with self.assertRaises(ValueError):
            q.split_command('python -c "print(1)', windows=True)

    def test_round_trip_with_list2cmdline(self):
        cases = [
            [WIN_PY, "-c", "print('x')"],
            ["a b", 'say "hi"', "trailing\\", "x\\\\y", ""],
            [r"C:\Program Files\tool.exe", "--path", "C:\\a b\\c\\\\"],
        ]
        for argv in cases:
            with self.subTest(argv=argv):
                self.assertEqual(q.split_command(subprocess.list2cmdline(argv), windows=True), argv)


class TestCommandName(unittest.TestCase):
    def test_windows_names_drop_the_suffix_and_case(self):
        self.assertEqual(q.command_name(r"C:\Tools\PyTest.EXE", windows=True), "pytest")
        self.assertEqual(q.command_name(r"C:\npm\claude.cmd", windows=True), "claude")

    def test_posix_names_are_unchanged(self):
        self.assertEqual(q.command_name("/usr/bin/pytest.exe", windows=False), "pytest.exe")

    def test_a_windows_model_runner_is_refused_on_every_os(self):
        self.assertEqual(q.is_model_command([r"C:\npm\claude.cmd", "-p", "x"]), "claude")
        self.assertEqual(q.is_model_command(["Codex.EXE", "exec"]), "codex")
        self.assertEqual(q.is_model_command([WIN_PY, "-c", "print(1)"]), "")   # negative control


class SpyRunner:
    def __init__(self, rc=0, out="ran 1 check", err=""):
        self.rc, self.out, self.err, self.calls = rc, out, err, []

    def __call__(self, argv, cwd, env, timeout):
        self.calls.append((list(argv), dict(env)))
        return self.rc, self.out, self.err


class TestRunCheckOnWindows(unittest.TestCase):
    def setUp(self):
        p = mock.patch.object(q, "_on_windows", return_value=True)
        p.start()
        self.addCleanup(p.stop)
        self.cwd = tempfile.mkdtemp(prefix="incierge-win-")
        self.addCleanup(shutil.rmtree, self.cwd, True)

    def test_the_program_path_reaches_the_runner_intact(self):
        spy = SpyRunner()
        item = q.run_check(CI_CHECK, self.cwd, runner=spy)
        self.assertEqual(spy.calls[0][0], [WIN_PY, "-c", "print('ran 1 check')"])
        self.assertEqual((item["result"], item["rc"]), ("pass", 0), item)

    def test_a_failing_check_is_fail(self):
        item = q.run_check(CI_CHECK, self.cwd, runner=SpyRunner(rc=3))
        self.assertEqual(item["result"], "fail", item)

    def test_a_check_that_did_not_start_is_unmeasurable(self):
        item = q.run_check(CI_CHECK, self.cwd, runner=SpyRunner(rc=None, out=""))
        self.assertEqual(item["result"], "unmeasurable", item)

    def test_an_unparsable_check_is_unmeasurable(self):
        spy = SpyRunner()
        item = q.run_check(WIN_PY + ' -c "print(1)', self.cwd, runner=spy)
        self.assertEqual(item["result"], "unmeasurable", item)
        self.assertEqual(spy.calls, [])

    def test_a_windows_model_runner_is_refused_before_it_runs(self):
        spy = SpyRunner()
        item = q.run_check(r"C:\npm\claude.cmd -p hello", self.cwd, runner=spy)
        self.assertNotEqual(item["result"], "pass", item)
        self.assertEqual(spy.calls, [])

    def test_model_credentials_are_stripped(self):
        spy = SpyRunner()
        with mock.patch.dict(os.environ, {"ANTHROPIC_API_KEY": "x", "OPENAI_API_KEY": "y"}):
            q.run_check(CI_CHECK, self.cwd, runner=spy)
        env = spy.calls[0][1]
        self.assertNotIn("ANTHROPIC_API_KEY", env)
        self.assertNotIn("OPENAI_API_KEY", env)

    def test_pytest_exe_that_collected_nothing_is_unmeasurable(self):
        self.assertTrue(q.runs_pytest([r"C:\venv\Scripts\pytest.exe -q"]))
        self.assertFalse(q.runs_pytest([CI_CHECK]))   # negative control
        item = q.run_check(r"C:\venv\Scripts\pytest.exe -q", self.cwd, runner=SpyRunner(rc=5, out="no tests ran"))
        self.assertEqual(item["result"], "unmeasurable", item)


def _git(repo, *args):
    return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, env=g.GIT_ENV)


class TestPatchBytes(unittest.TestCase):
    """A range whose files have CRLF content and no final newline applies exactly as git produced it."""

    def setUp(self):
        self.base = pathlib.Path(tempfile.mkdtemp(prefix="incierge-crlf-"))
        self.addCleanup(shutil.rmtree, str(self.base), True)
        self.repo = self.base / "repo"
        self.repo.mkdir()
        _git(self.repo, "init", "-q")
        _git(self.repo, "config", "core.autocrlf", "false")

    def _commit(self, files, msg):
        for rel, data in files.items():
            (self.repo / rel).write_bytes(data)
        _git(self.repo, "add", "-A")
        _git(self.repo, "commit", "-q", "-m", msg)

    def _range_patch(self, files_a, files_b):
        self._commit(files_a, "base")
        self._commit(files_b, "change")
        rc, text, _ = q.git_diff_text(self.repo, "--binary", "HEAD~1..HEAD")
        self.assertEqual(rc, 0)
        _git(self.repo, "checkout", "-q", "HEAD~1")
        return text

    def test_crlf_and_no_final_newline_survive_the_round_trip(self):
        text = self._range_patch({"crlf.txt": b"a\r\nb\r\n", "nonl.json": b'{"k": 1}'},
                                 {"crlf.txt": b"a\r\nc\r\n", "nonl.json": b'{"k": 2}'})
        self.assertIn("\r\n", text)
        self.assertIn("No newline at end of file", text)
        pf = self.base / "ok.diff"
        q.write_patch(pf, text)
        self.assertEqual(pf.read_bytes(), text.encode("utf-8"))
        cp = subprocess.run(["git", "-C", str(self.repo), "apply", "--check", str(pf)], capture_output=True)
        self.assertEqual(cp.returncode, 0, cp.stderr)

    def test_a_newline_translated_patch_does_not_apply(self):
        # negative control: the Windows text-mode write that broke the oracle-declaration test
        text = self._range_patch({"nonl.json": b'{"k": 1}'}, {"nonl.json": b'{"k": 2}'})
        pf = self.base / "bad.diff"
        pf.write_bytes(text.replace("\n", "\r\n").encode("utf-8"))
        cp = subprocess.run(["git", "-C", str(self.repo), "apply", "--check", str(pf)], capture_output=True)
        self.assertNotEqual(cp.returncode, 0)


if __name__ == "__main__":
    unittest.main()
