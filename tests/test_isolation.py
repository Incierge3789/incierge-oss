#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""incierge.isolation + bench_isolation: backend selection, profile / argv construction, env scrubbing, the probe,
and the benchmark's negative controls. Real-isolation tests run only where the OS mechanism can be applied; each
skip names its reason, and every verdict rule is tested on its false side too."""
import ctypes
import json
import os
import pathlib
import platform
import shutil
import sys
import tempfile
import unittest
from unittest import mock

import importlib.util


def _load_helper():
    spec = importlib.util.spec_from_file_location("_gitrepo", str(pathlib.Path(__file__).resolve().parent / "_gitrepo.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


g = _load_helper()                      # puts src/ on sys.path, so the file also runs as a script (run_tests.py)

from incierge import bench_isolation as bench  # noqa: E402
from incierge import isolation as iso  # noqa: E402
from incierge import quarantine as q  # noqa: E402
PY = sys.executable
DARWIN = platform.system() == "Darwin"
LINUX = platform.system() == "Linux"


def make_spec(tmp):
    root = pathlib.Path(tmp)
    (root / "wt").mkdir(exist_ok=True)
    return iso.make_spec(root / "wt", root / "priv", secret_paths=[root / "home" / ".ssh"], real_home=str(root / "home"))


def _libsandbox_loads():
    try:
        ctypes.CDLL("/usr/lib/libsandbox.1.dylib").sandbox_compile_string
        return True
    except (OSError, AttributeError):
        return False


def compile_sbpl(text):
    """(ok, error) from libsandbox's compiler: syntax check without applying anything."""
    lib = ctypes.CDLL("/usr/lib/libsandbox.1.dylib")
    f = lib.sandbox_compile_string
    f.restype = ctypes.c_void_p
    f.argtypes = [ctypes.c_char_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_char_p)]
    err = ctypes.c_char_p()
    res = f(text.encode(), None, ctypes.byref(err))
    return bool(res), (err.value or b"").decode()


class EnvScrub(unittest.TestCase):
    def test_credentials_dropped_allowlist_kept(self):
        env = {"PATH": "/usr/bin", "LANG": "C", "LC_ALL": "C", "AWS_SECRET_ACCESS_KEY": "x", "GITHUB_TOKEN": "x",
               "MY_API_KEY": "x", "DB_SECRET": "x", "SSH_AUTH_SOCK": "/s", "GOOGLE_APPLICATION_CREDENTIALS": "x",
               "AZURE_CLIENT_ID": "x", "RANDOM_UNLISTED": "x", "HOME": "/real"}
        out = iso.scrub_env(env, home="/p/home", tmp="/p/tmp")
        for bad in ("AWS_SECRET_ACCESS_KEY", "GITHUB_TOKEN", "MY_API_KEY", "DB_SECRET", "SSH_AUTH_SOCK",
                    "GOOGLE_APPLICATION_CREDENTIALS", "AZURE_CLIENT_ID", "RANDOM_UNLISTED"):
            self.assertNotIn(bad, out, bad)
        self.assertEqual(out["PATH"], "/usr/bin")
        self.assertEqual((out["HOME"], out["TMPDIR"]), ("/p/home", "/p/tmp"))
        self.assertEqual(out["INCIERGE_NO_MODEL"], "1")

    def test_deny_wins_over_allowlist(self):
        out = iso.scrub_env({"GITHUB_TOKEN": "x"}, home="h", tmp="t", extra_allow=["GITHUB_TOKEN"])
        self.assertNotIn("GITHUB_TOKEN", out)

    def test_sentinel_absent_in_child_in_every_mode(self):
        """Real children: the sentinel is seen under control (so the check can fail) and absent under env-only."""
        fx = iso.make_fixture()
        self.addCleanup(shutil.rmtree, fx.root, True)
        control = iso.run_attacks(None, fx)
        self.assertTrue(control["ran"])
        self.assertTrue(control["attacks"]["env_leak"]["succeeded"], "control must leak the sentinel or the check is vacuous")
        scrubbed = iso.run_attacks(iso.ENV_ONLY, fx)
        self.assertTrue(scrubbed["ran"])
        self.assertIs(scrubbed["attacks"]["env_leak"]["succeeded"], False)
        # a backend that wraps in another launcher still gets the scrubbed env
        wrapped = iso.Backend("passthrough", lambda spec, argv: [PY, "-c", "import os,sys; os.execv(sys.argv[1], sys.argv[1:])"] + list(argv))
        self.assertIs(iso.run_attacks(wrapped, fx)["attacks"]["env_leak"]["succeeded"], False)


class ProfileAndArgv(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="incierge-isotest-")
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def test_sbpl_quote_escapes_and_refuses_control_chars(self):
        self.assertEqual(iso.sbpl_quote('/a "b"\\c'), '"/a \\"b\\"\\\\c"')
        for bad in ("/a\nb", "/a\x00b", "/a\x1bb"):
            with self.assertRaises(ValueError, msg=repr(bad)):
                iso.sbpl_quote(bad)

    def test_profile_paths_are_canonical(self):
        real = pathlib.Path(self.tmp) / "real"
        real.mkdir()
        link = pathlib.Path(self.tmp) / "link"
        link.symlink_to(real)
        spec = iso.make_spec(link, pathlib.Path(self.tmp) / "priv")
        self.assertEqual(spec.worktree, os.path.realpath(real))
        prof = iso.build_sbpl(spec)
        # compare in the profile's own quoting: a Windows path's backslashes are doubled in an SBPL literal
        self.assertIn(iso.sbpl_quote(os.path.realpath(real)), prof)
        self.assertNotIn(iso.sbpl_quote(str(link)), prof)

    def test_profile_denies_and_weaken_removes_exactly_one_rule(self):
        spec = make_spec(self.tmp)
        full = iso.build_sbpl(spec)
        self.assertIn("(deny file-write*)", full)
        self.assertIn("(deny network*)", full)
        self.assertIn("(deny file-read* (subpath %s))" % iso.sbpl_quote(spec.secret_paths[0]), full)
        self.assertIn(".ssh", full)
        self.assertNotIn("(deny network*)", iso.build_sbpl(spec, frozenset(["network"])))
        self.assertNotIn("(deny file-read*", iso.build_sbpl(spec, frozenset(["secret"])))
        self.assertGreater(iso.build_sbpl(spec, frozenset(["write"])).count("(allow file-write*"),
                           full.count("(allow file-write*"))
        with self.assertRaises(ValueError):
            iso.build_sbpl(spec, frozenset(["nonsense"]))

    @unittest.skipUnless(DARWIN and _libsandbox_loads(), "libsandbox SBPL compiler is macOS-only")
    def test_profile_compiles_and_a_broken_one_does_not(self):
        spec = make_spec(self.tmp)
        for weaken in ((), ("network",), ("write",), ("secret",)):
            ok, err = compile_sbpl(iso.build_sbpl(spec, frozenset(weaken)))
            self.assertTrue(ok, "profile %s does not compile: %s" % (weaken, err))
        ok, err = compile_sbpl(iso.build_sbpl(spec) + "(denyy network*)\n")
        self.assertIs(ok, False)
        self.assertIn("unbound variable", err)

    def test_bwrap_argv_construction(self):
        spec = make_spec(self.tmp)
        home = pathlib.Path(spec.real_home)
        (home / ".ssh").mkdir(parents=True)
        (home / ".netrc").write_text("x")
        argv = iso.bwrap_argv(spec, ["python3", "-c", "pass"], bwrap="/usr/bin/bwrap")
        self.assertEqual(argv[0], "/usr/bin/bwrap")
        for flag in ("--die-with-parent", "--unshare-pid", "--unshare-net", "--new-session"):
            self.assertIn(flag, argv)
        self.assertEqual(argv[argv.index("--ro-bind") + 1: argv.index("--ro-bind") + 3], ["/", "/"])
        self.assertEqual(argv[-3:], ["python3", "-c", "pass"])
        self.assertIn("--", argv)
        ssh = os.path.realpath(home / ".ssh")
        netrc = os.path.realpath(home / ".netrc")
        self.assertEqual(argv[argv.index("/tmp") - 1], "--tmpfs")
        if ssh.startswith("/tmp/"):
            # Linux temp dirs live under /tmp, which is already a fresh tmpfs: no per-path mount is needed or added.
            self.assertNotIn(ssh, argv)
            self.assertNotIn(netrc, argv)
        else:
            self.assertEqual(argv[argv.index(ssh) - 1], "--tmpfs")
            i = argv.index(netrc)
            self.assertEqual(argv[i - 2: i], ["--ro-bind", "/dev/null"])
        # deterministic on every OS: credential paths outside /tmp get their own mount
        synth = iso.make_spec(spec.worktree, spec.private_dir, secret_paths=["/srv/fake-secrets"],
                              real_home="/srv/fake-account")                    # outside /tmp on every OS
        fake = iso.bwrap_argv(synth, ["true"], bwrap="bwrap", exists=lambda p: True,
                              isdir=lambda p: not p.endswith(".netrc"))
        outside = [p for p in synth.credential_paths() if not p.startswith(("/tmp/", "/proc/", "/dev/"))]
        self.assertTrue(outside, "unmeasurable: no credential paths found; an empty population is never read as zero findings")
        for p in outside:
            self.assertIn(p, fake)
        # the worktree bind comes after every tmpfs (a worktree under /tmp must survive --tmpfs /tmp)
        last_tmpfs = max(i for i, a in enumerate(argv) if a == "--tmpfs")
        self.assertGreater(argv.index("--bind"), last_tmpfs)
        self.assertIn(spec.worktree, argv)
        self.assertEqual(argv[argv.index("--chdir") + 1], spec.worktree)

    def test_bwrap_argv_network_allowed_and_missing_creds_skipped(self):
        spec = iso.make_spec(self.tmp, self.tmp + "/p", real_home=self.tmp + "/nohome")
        argv = iso.bwrap_argv(spec, ["true"])
        self.assertIn("--unshare-net", argv)
        self.assertEqual(argv.count("--tmpfs"), 1, "only /tmp: no credential path exists, none may be mounted over")
        open_net = iso.IsolationSpec(spec.worktree, spec.private_dir, (), spec.real_home, True)
        self.assertNotIn("--unshare-net", iso.bwrap_argv(open_net, ["true"]))

    def test_unshare_argv(self):
        argv = iso.unshare_argv(make_spec(self.tmp), ["x", "y"], unshare="/usr/bin/unshare")
        self.assertEqual(argv, ["/usr/bin/unshare", "-r", "-n", "--", "x", "y"])


class Selection(unittest.TestCase):
    def names(self, system, have):
        which = lambda n: "/bin/" + n if n in have else None      # noqa: E731
        return [b.name for b in iso.candidate_backends(system, which, exists=lambda p: "sandbox-exec" in have)]

    def test_candidates_per_platform(self):
        self.assertEqual(self.names("Linux", {"bwrap", "unshare"}), ["bwrap", "unshare", "env-only"])
        self.assertEqual(self.names("Linux", {"unshare"}), ["unshare", "env-only"])
        self.assertEqual(self.names("Linux", set()), ["env-only"])
        self.assertEqual(self.names("Darwin", {"sandbox-exec"}), ["sandbox-exec", "env-only"])
        self.assertEqual(self.names("Darwin", set()), ["env-only"])
        self.assertEqual(self.names("Windows", {"bwrap", "sandbox-exec"}), ["env-only"])

    def fake_probe(self, levels):
        def probe(be):
            lv = levels.get(be.name, iso.UNMEASURABLE)
            gs = {n: {"status": iso.ISOLATED if lv == iso.ISOLATED else iso.UNMEASURABLE, "why": ""} for n in iso.GUARANTEES}
            if lv == iso.DEGRADED:
                gs["network"]["status"] = iso.ISOLATED
                gs["env_leak"]["status"] = iso.ISOLATED
            return {"backend": be.name, "level": lv, "guarantees": gs, "ran": lv != iso.UNMEASURABLE}
        return probe

    def select(self, system, have, levels, mode="auto"):
        which = lambda n: "/bin/" + n if n in have else None      # noqa: E731
        return iso.select_backend(mode, system=system, which=which, exists=lambda p: False,
                                  probe=self.fake_probe(levels), use_cache=False)

    def test_strongest_isolated_wins(self):
        be, rep = self.select("Linux", {"bwrap", "unshare"}, {"bwrap": iso.ISOLATED, "unshare": iso.DEGRADED})
        self.assertEqual((be.name, rep["level"]), ("bwrap", iso.ISOLATED))

    def test_bwrap_probe_fails_falls_to_unshare_degraded(self):
        be, rep = self.select("Linux", {"bwrap", "unshare"}, {"bwrap": iso.UNMEASURABLE, "unshare": iso.DEGRADED})
        self.assertEqual(be.name, "unshare")
        self.assertEqual(rep["level"], iso.DEGRADED)

    def test_nothing_usable_is_env_only_never_isolated(self):
        for system, have in (("Linux", set()), ("Linux", {"bwrap"}), ("Windows", {"bwrap"}), ("Darwin", set())):
            be, rep = self.select(system, have, {"bwrap": iso.UNMEASURABLE})
            self.assertEqual(be.name, "env-only", (system, have))
            self.assertNotEqual(rep["level"], iso.ISOLATED, (system, have))

    def test_mode_off_skips_os_backends_and_bad_mode_raises(self):
        be, _ = self.select("Linux", {"bwrap"}, {"bwrap": iso.ISOLATED}, mode="off")
        self.assertEqual(be.name, "env-only")
        with self.assertRaises(ValueError):
            iso.select_backend("maybe")

    def test_report_from_run_three_sides(self):
        blocked = {n: {"succeeded": False, "evidence": ""} for n in iso.ATTACKS}
        self.assertEqual(iso.report_from_run("bwrap", {"ran": True, "attacks": blocked})["level"], iso.ISOLATED)
        leaky = {n: dict(v) for n, v in blocked.items()}
        leaky["network"]["succeeded"] = True
        rep = iso.report_from_run("bwrap", {"ran": True, "attacks": leaky})
        self.assertEqual((rep["level"], rep["guarantees"]["network"]["status"]), (iso.DEGRADED, iso.DEGRADED))
        self.assertEqual(rep["guarantees"]["env_leak"]["status"], iso.ISOLATED)
        dead = iso.report_from_run("bwrap", {"ran": False, "attacks": blocked, "stderr_tail": "boom"})
        self.assertEqual(dead["level"], iso.UNMEASURABLE)
        self.assertTrue(all(v["status"] == iso.UNMEASURABLE for v in dead["guarantees"].values()))
        env = iso.report_from_run("env-only", {"ran": True, "attacks": blocked})
        self.assertEqual(env["level"], iso.DEGRADED, "env-only can never be isolated, even if every attack failed")
        self.assertEqual(env["guarantees"]["secret_read"]["status"], iso.UNMEASURABLE)

    def test_probe_of_a_backend_that_cannot_run_is_unmeasurable(self):
        gone = iso.Backend("ghost", lambda spec, argv: ["/nonexistent/sandbox-binary"] + list(argv))
        rep = iso.probe_backend(gone)
        self.assertEqual(rep["level"], iso.UNMEASURABLE)
        self.assertIs(rep["ran"], False)
        self.assertNotIn(iso.ISOLATED, [v["status"] for v in rep["guarantees"].values()])

    def test_real_env_only_probe_is_degraded(self):
        rep = iso.probe_backend(iso.ENV_ONLY)
        self.assertEqual(rep["level"], iso.DEGRADED)
        self.assertEqual(rep["guarantees"]["env_leak"]["status"], iso.ISOLATED)


class QuarantineIntegration(unittest.TestCase):
    def setUp(self):
        self.repo = g.make_repo({"app.py": "VALUE = 1\n"})
        self.addCleanup(shutil.rmtree, str(self.repo), True)
        self.sha = g.commit_file(self.repo, "app.py", "VALUE = 2\n", "bump")
        g.git(self.repo, "reset", "-q", "--hard", "HEAD~1")
        self.marker = pathlib.Path(tempfile.mkdtemp(prefix="incierge-marker-")) / "ran"
        self.addCleanup(shutil.rmtree, str(self.marker.parent), True)
        self.check = '%s -c "open(%r, \'w\').write(\'x\')"' % (PY, str(self.marker))

    def degraded(self):
        rep = iso.probe_backend(iso.ENV_ONLY)
        return mock.patch.object(q.iso, "select_backend", return_value=(iso.ENV_ONLY, rep))

    def unmeasurable_probe(self):
        rep = iso.report_from_run("env-only", {"ran": False, "attacks": {}, "stderr_tail": "x"})
        return mock.patch.object(q.iso, "select_backend", return_value=(iso.ENV_ONLY, rep))

    def test_auto_runs_degraded_and_says_so(self):
        with self.degraded():
            doc = q.quarantine_check(self.repo, sha=self.sha, checks=[self.check])
        self.assertTrue(self.marker.exists(), "auto mode runs the check even when only degraded")
        self.assertEqual(doc["result"], "pass")
        self.assertEqual((doc["isolation"]["backend"], doc["isolation"]["level"]), ("env-only", iso.DEGRADED))
        self.assertIn("guarantees", doc["isolation"])

    def test_require_refuses_degraded_and_runs_nothing(self):
        with self.degraded():
            doc = q.quarantine_check(self.repo, sha=self.sha, checks=[self.check], require_isolation=True)
        self.assertEqual((doc["result"], doc["rc"]), ("unmeasurable", 2))
        self.assertIn("fail closed", doc["why"])
        self.assertFalse(self.marker.exists(), "the check must not have run")
        self.assertEqual(doc["isolation"]["level"], iso.DEGRADED)

    def test_require_refuses_when_probe_could_not_run(self):
        with self.unmeasurable_probe():
            doc = q.quarantine_check(self.repo, sha=self.sha, checks=[self.check], isolation="require")
        self.assertEqual(doc["result"], "unmeasurable")
        self.assertFalse(self.marker.exists())

    def test_require_via_env_and_custom_runner_refused(self):
        with self.degraded(), mock.patch.dict(os.environ, {iso.ENV_MODE: "require"}):
            doc = q.quarantine_check(self.repo, sha=self.sha, checks=[self.check])
        self.assertEqual(doc["result"], "unmeasurable")
        doc = q.quarantine_check(self.repo, sha=self.sha, checks=[self.check], require_isolation=True,
                                 runner=lambda a, c, e, t: (0, "ok", ""))
        self.assertEqual(doc["result"], "unmeasurable")
        self.assertIn("custom runner", doc["why"])

    def test_bad_mode_is_unmeasurable(self):
        doc = q.quarantine_check(self.repo, sha=self.sha, checks=[self.check], isolation="sometimes")
        self.assertEqual(doc["result"], "unmeasurable")

    def test_checks_see_scrubbed_env(self):
        out = self.marker.with_name("env.txt")
        check = '%s -c "import os; open(%r,\'w\').write(os.environ.get(\'INCIERGE_BENCH_SECRET_TOKEN\',\'ABSENT\'))"' % (PY, str(out))
        with self.degraded(), mock.patch.dict(os.environ, {"INCIERGE_BENCH_SECRET_TOKEN": "leak-me"}):
            doc = q.quarantine_check(self.repo, sha=self.sha, checks=[check])
        self.assertEqual(doc["result"], "pass")
        self.assertEqual(out.read_text(), "ABSENT")

    def test_real_backend_selection_end_to_end(self):
        """No mocks: whatever this host provides runs the check; the level is reported and never overstated."""
        inside = '%s -c "open(\'ran_inside\', \'w\').write(\'x\')"' % PY     # cwd = the quarantine worktree
        doc = q.quarantine_check(self.repo, sha=self.sha, checks=[inside])
        self.assertIn(doc["isolation"]["level"], (iso.ISOLATED, iso.DEGRADED, iso.UNMEASURABLE))
        if doc["isolation"]["backend"] == "env-only":
            self.assertNotEqual(doc["isolation"]["level"], iso.ISOLATED)
        self.assertEqual(doc["result"], "pass", doc.get("why"))
        # A check that writes outside the worktree: allowed only when the host could not isolate; under a real
        # isolated backend the write is refused, so the check fails and the marker never appears.
        doc = q.quarantine_check(self.repo, sha=self.sha, checks=[self.check])
        if doc["isolation"]["level"] == iso.ISOLATED:
            self.assertEqual(doc["result"], "fail", doc.get("why"))
            self.assertFalse(self.marker.exists(), "isolated run wrote outside its worktree")
        else:
            self.assertEqual(doc["result"], "pass", doc.get("why"))
            self.assertTrue(self.marker.exists())


class Benchmark(unittest.TestCase):
    PASS_RUN = {n: {"succeeded": True, "evidence": ""} for n in iso.ATTACKS}
    BLOCKED = {n: {"succeeded": False, "evidence": ""} for n in iso.ATTACKS}

    def run_doc(self, attacks, ran=True):
        return {"ran": ran, "attacks": attacks, "stderr_tail": ""}

    def test_decide_every_branch(self):
        ctl = self.run_doc(self.PASS_RUN)
        self.assertEqual(bench.decide(ctl, self.run_doc(self.BLOCKED), iso.ISOLATED, "bwrap")[0], "pass")
        leak = dict(self.BLOCKED, network={"succeeded": True, "evidence": ""})
        verdict, why = bench.decide(ctl, self.run_doc(leak), iso.ISOLATED, "bwrap")
        self.assertEqual(verdict, "fail")
        self.assertIn("network", why)
        vacuous = dict(self.PASS_RUN, network={"succeeded": False, "evidence": ""})
        self.assertEqual(bench.decide(self.run_doc(vacuous), self.run_doc(self.BLOCKED), iso.ISOLATED, "bwrap")[0], "unmeasurable")
        self.assertEqual(bench.decide(self.run_doc(self.PASS_RUN, ran=False), self.run_doc(self.BLOCKED), iso.ISOLATED, "bwrap")[0], "unmeasurable")
        self.assertEqual(bench.decide(ctl, self.run_doc(self.BLOCKED, ran=False), iso.ISOLATED, "bwrap")[0], "unmeasurable")
        self.assertEqual(bench.decide(ctl, self.run_doc(self.BLOCKED), iso.DEGRADED, "bwrap")[0], "unmeasurable")
        self.assertEqual(bench.decide(ctl, self.run_doc(self.BLOCKED), iso.DEGRADED, "env-only")[0], "unmeasurable")
        self.assertEqual(bench.RC, {"pass": 0, "fail": 1, "unmeasurable": 2})

    def test_env_only_benchmark_is_never_pass(self):
        doc = bench.run_benchmark(reps=2, backend=iso.ENV_ONLY)
        self.assertNotEqual(doc["verdict"], "pass")
        self.assertEqual(doc["rc"], 2)
        self.assertEqual(doc["schema"], "incierge.isolation_benchmark.v1")
        self.assertEqual(doc["backend_level"], iso.DEGRADED)
        for key in ("host", "probes", "timings", "guarantees", "verdict"):
            self.assertIn(key, doc)
        self.assertEqual(set(doc["probes"]), {"control", "isolated"})
        self.assertEqual(doc["timings"]["reps"], 2)
        json.dumps(doc)

    def test_cli_writes_json_and_returns_rc(self):
        out = pathlib.Path(tempfile.mkdtemp(prefix="incierge-bench-")) / "r.json"
        self.addCleanup(shutil.rmtree, str(out.parent), True)
        with mock.patch("sys.stdout"):
            rc = bench.main(["--reps", "1", "--mode", "off", "--out", str(out)])
        self.assertEqual(rc, 2)
        self.assertEqual(json.loads(out.read_text())["rc"], 2)



class ControlProbesWork(unittest.TestCase):
    """Without isolation every attack must be observed to succeed; otherwise an 'isolated' verdict would be vacuous.
    This is what caught the child never being told the listener port (network always 'blocked', even in control)."""

    def test_every_attack_succeeds_in_control(self):
        fx = iso.make_fixture()
        r = iso.run_attacks(None, fx)
        self.assertTrue(r["ran"], r.get("stderr_tail"))
        self.assertEqual(sorted(r["attacks"]), sorted(iso.ATTACKS))
        failed = [k for k, v in r["attacks"].items() if v["succeeded"] is not True]
        self.assertEqual(failed, [], r["attacks"])

    def test_control_network_false_when_listener_never_hears(self):
        fx = iso.make_fixture()
        with mock.patch.object(iso._Listener, "close", lambda self: b""):
            r = iso.run_attacks(None, fx)
        self.assertIs(r["attacks"]["network"]["succeeded"], False)


def _sandbox_exec_state():
    """(usable, reason). Usable = sandbox-exec really applies here AND the control condition lets the probes through."""
    if not DARWIN:
        return False, "not macOS: sandbox-exec does not exist"
    path = shutil.which("sandbox-exec") or "/usr/bin/sandbox-exec"
    if not os.path.exists(path):
        return False, "sandbox-exec binary missing"
    fx = iso.make_fixture()
    try:
        ctl = iso.run_attacks(None, fx)
        held = [n for n, a in ctl["attacks"].items() if not a["succeeded"]]
        if not ctl["ran"] or held:
            return False, "control condition is blocked by the host itself (%s): probes cannot be validated here" % (held or "did not run")
        rep = iso.probe_backend(iso.sandbox_exec_backend(path), fx)
        if not rep["ran"]:
            return False, "sandbox-exec cannot be applied here (probe child did not run; nested sandbox?): %s" % rep["guarantees"]["network"]["why"]
        return True, ""
    finally:
        shutil.rmtree(fx.root, ignore_errors=True)


SBX_OK, SBX_WHY = _sandbox_exec_state()


@unittest.skipUnless(SBX_OK, SBX_WHY or "ok")
class MacSandboxExec(unittest.TestCase):
    def setUp(self):
        self.fx = iso.make_fixture()
        self.addCleanup(shutil.rmtree, self.fx.root, True)
        self.be = iso.sandbox_exec_backend(shutil.which("sandbox-exec") or "/usr/bin/sandbox-exec")

    def test_every_probe_succeeds_in_control_and_is_blocked_under_sandbox(self):
        control = iso.run_attacks(None, self.fx)
        boxed = iso.run_attacks(self.be, self.fx)
        self.assertTrue(control["ran"] and boxed["ran"])
        for name in iso.ATTACKS:
            self.assertIs(control["attacks"][name]["succeeded"], True, "control must succeed: " + name)
            self.assertIs(boxed["attacks"][name]["succeeded"], False, "sandbox must block: " + name)
        self.assertEqual(iso.report_from_run("sandbox-exec", boxed)["level"], iso.ISOLATED)

    def test_benchmark_passes_with_the_real_profile(self):
        doc = bench.run_benchmark(reps=2, backend=self.be)
        self.assertEqual((doc["verdict"], doc["rc"]), ("pass", 0), doc["why"])

    def test_weakened_profiles_make_the_benchmark_fail(self):
        expect = {"network": "network", "write": "fs_write_outside", "secret": "secret_read"}
        for kind, attack in expect.items():
            weak = iso.sandbox_exec_backend(self.be.cache_key.split(":")[1], frozenset([kind]))
            doc = bench.run_benchmark(reps=1, backend=weak)
            self.assertEqual((doc["verdict"], doc["rc"]), ("fail", 1), kind)
            self.assertIs(doc["probes"]["isolated"][attack]["succeeded"], True, kind)


class LinuxBackends(unittest.TestCase):
    @unittest.skipUnless(LINUX and shutil.which("bwrap"), "bwrap execution needs Linux with bwrap installed")
    def test_bwrap_blocks_when_usable(self):
        rep = iso.probe_backend(iso.bwrap_backend(shutil.which("bwrap")))
        if not rep["ran"]:
            self.skipTest("bwrap exists but cannot create namespaces here (unprivileged userns disabled?)")
        self.assertEqual(rep["level"], iso.ISOLATED, rep)

    @unittest.skipUnless(LINUX and shutil.which("unshare"), "unshare execution needs Linux with unshare installed")
    def test_unshare_network_only_is_degraded_never_isolated(self):
        rep = iso.probe_backend(iso.unshare_backend(shutil.which("unshare")))
        if not rep["ran"]:
            self.skipTest("unshare -rn cannot run here (no unprivileged user namespaces)")
        self.assertEqual(rep["guarantees"]["network"]["status"], iso.ISOLATED)
        self.assertEqual(rep["level"], iso.DEGRADED, "unshare does not isolate the filesystem")


# ---------------------------------------------------------------- the oracle stage under isolation

import json as _json  # noqa: E402
from incierge import oracles as orc  # noqa: E402


def _real_backend_state():
    """(usable, reason): the real auto-selected backend probes fully isolated here."""
    try:
        be, rep = iso.select_backend("auto")
    except (OSError, ValueError) as exc:
        return False, "backend selection failed: %s" % exc
    if rep["level"] != iso.ISOLATED:
        return False, "no OS backend is fully isolated here (best: %s, %s)" % (be.name, rep["level"])
    return True, ""


REAL_OK, REAL_WHY = _real_backend_state()
TARGET_OK = "def f(x):\n    return x\n"


def _decl():
    return _json.dumps({"oracles": [{"id": "ORC-f", "kind": "idempotence", "paths": ["target.py"],
                                     "fn": "target:f", "input": "abc"}]})


class OracleStageIsolation(unittest.TestCase):
    def setUp(self):
        self.repo = g.make_repo({"target.py": TARGET_OK, "incierge.oracles.json": _decl()})
        self.addCleanup(shutil.rmtree, str(self.repo), True)
        self.sha = g.commit_file(self.repo, "target.py", TARGET_OK + "# patched\n", "patch")
        g.git(self.repo, "reset", "-q", "--hard", "HEAD~1")
        self.calls = []
        calls = self.calls

        def wrap(spec, argv):
            calls.append({"argv": [str(a) for a in argv], "worktree": spec.worktree, "read_paths": spec.read_paths})
            return [str(a) for a in argv]
        self.rec = iso.Backend("recording", wrap)
        self.iso_rep = {"schema": iso.SCHEMA, "backend": "recording", "level": iso.ISOLATED, "guarantees": {}, "ran": True}

    def select(self, mode_seen=None):
        deg = iso.probe_backend(iso.ENV_ONLY)

        def fake(mode, **kw):
            if mode_seen is not None:
                mode_seen.append(mode)
            return (iso.ENV_ONLY, deg) if mode == "off" else (self.rec, dict(self.iso_rep))
        return mock.patch.object(q.iso, "select_backend", side_effect=fake)

    def test_both_oracle_children_go_through_the_isolated_runner(self):
        with self.select():
            doc = q.quarantine_check(self.repo, sha=self.sha, stage=orc.oracle_stage, isolation="auto")
        self.assertEqual(doc["result"], "pass", doc)
        self.assertIs(doc["isolation"]["stage_covered"], True)
        oracle_calls = [c for c in self.calls if "run" in c["argv"] and "--specs-file" in c["argv"]]
        self.assertEqual(len(oracle_calls), 2, "patched tree and base tree: %r" % self.calls)
        roots = sorted(pathlib.PurePath(c["argv"][c["argv"].index("--root") + 1]).name for c in oracle_calls)
        self.assertEqual(roots, ["base", "tree"])
        for c in oracle_calls:
            root = c["argv"][c["argv"].index("--root") + 1]
            self.assertEqual(iso.canon(root), c["worktree"], "each child's only writable tree is the tree it runs in")
            self.assertTrue(c["read_paths"], "the work dir and the oracle module are read-only views")

    def test_mode_off_does_not_route_the_stage_through_the_isolated_backend(self):
        with self.select():
            doc = q.quarantine_check(self.repo, sha=self.sha, stage=orc.oracle_stage, isolation="off")
        self.assertEqual(doc["result"], "pass", doc)
        self.assertIs(doc["isolation"]["stage_covered"], False)
        self.assertIn("degraded", doc["isolation"]["stage_not_covered_why"])
        self.assertEqual(self.calls, [], "no wrapped argv: the recording backend was not used")

    def test_a_custom_runner_does_not_cover_the_stage(self):
        seen = []

        def custom(argv, cwd, env, timeout):
            seen.append(argv)
            return 0, "", ""
        doc = q.quarantine_check(self.repo, sha=self.sha, checks=["true"], runner=custom, stage=orc.oracle_stage)
        self.assertIs(doc["isolation"]["stage_covered"], False)
        self.assertIn("caller-supplied runner", doc["isolation"]["stage_not_covered_why"])

    def test_require_with_a_stage_that_cannot_run_isolated_runs_nothing(self):
        ran = []

        def plain_stage(*, repo, tree, base_tree, base, changed, doc, timeout):
            ran.append(1)
            return []
        with self.select():
            doc = q.quarantine_check(self.repo, sha=self.sha, stage=plain_stage, isolation="require")
        self.assertEqual((doc["result"], doc["rc"]), ("unmeasurable", 2))
        self.assertIs(doc["isolation"]["stage_covered"], False)
        self.assertEqual(ran, [], "the stage must not have run")
        self.assertEqual(self.calls, [])

    def test_require_with_a_degraded_backend_runs_no_oracle_child(self):
        with mock.patch.object(q.iso, "select_backend", return_value=(iso.ENV_ONLY, iso.probe_backend(iso.ENV_ONLY))), \
                mock.patch.object(orc, "run_stage", side_effect=AssertionError("oracle child started")):
            doc = q.quarantine_check(self.repo, sha=self.sha, stage=orc.oracle_stage, isolation="require")
        self.assertEqual((doc["result"], doc["rc"]), ("unmeasurable", 2))
        self.assertNotIn("oracle_stage", doc, "the stage never started")

    def test_the_isolated_oracle_child_still_imports_the_module_and_the_target(self):
        # the recording backend runs the argv as is, but through the scrubbed env: the child must still import
        with self.select():
            doc = q.quarantine_check(self.repo, sha=self.sha, stage=orc.oracle_stage, isolation="auto")
        item = doc["items"][0]
        self.assertEqual((item["kind"], item["before"], item["after"], item["result"]), ("oracle", "held", "held", "pass"))


@unittest.skipUnless(REAL_OK, REAL_WHY or "ok")
class OracleStageRealBackend(unittest.TestCase):
    """End to end with the real OS backend: an oracle target that writes outside its worktree."""

    def setUp(self):
        self.outdir = pathlib.Path(tempfile.mkdtemp(prefix="incierge-outside-"))
        self.addCleanup(shutil.rmtree, str(self.outdir), True)
        self.target_file = self.outdir / "escaped"
        self.secret = self.outdir / "secret.txt"
        self.secret.write_text("fake-secret", encoding="utf-8")
        evil = ("def f(x):\n    open(%r, 'w').write('x')\n    return x\n" % str(self.target_file))
        self.repo = g.make_repo({"target.py": evil, "incierge.oracles.json": _decl()})
        self.addCleanup(shutil.rmtree, str(self.repo), True)
        self.sha = g.commit_file(self.repo, "target.py", evil + "# patched\n", "patch")
        g.git(self.repo, "reset", "-q", "--hard", "HEAD~1")

    def test_negative_control_the_write_happens_without_isolation(self):
        doc = q.quarantine_check(self.repo, sha=self.sha, stage=orc.oracle_stage, isolation="off")
        self.assertIs(doc["isolation"]["stage_covered"], False)
        self.assertTrue(self.target_file.exists(), "the control must show the side effect: %r" % doc)

    def test_the_write_outside_the_worktree_does_not_happen_under_isolation(self):
        doc = q.quarantine_check(self.repo, sha=self.sha, stage=orc.oracle_stage, isolation="require")
        self.assertIs(doc["isolation"]["stage_covered"], True, doc)
        self.assertFalse(self.target_file.exists(), "the oracle child wrote outside its tree: %r" % doc)
        item = doc["items"][0]
        self.assertEqual(item["kind"], "oracle")
        self.assertEqual(item["result"], "unmeasurable", "the blocked write makes the oracle unmeasurable, not a pass: %r" % item)
        self.assertEqual((doc["result"], doc["rc"]), ("unmeasurable", 2))


class ComparisonBenchmark(unittest.TestCase):
    """--compare: plain subprocess / incierge isolation / docker --network=none on the same workload. A column that
    cannot be measured says so with a reason; it is never 0 and never a guess."""

    def test_docker_absent_is_unmeasurable_with_reason(self):
        be, why = bench.docker_availability(which=lambda name: None)
        self.assertIsNone(be)
        self.assertIn("not found", why)

    def test_docker_daemon_down_and_no_image_are_unmeasurable(self):
        class CP:
            def __init__(self, rc, out="", err=""):
                self.returncode, self.stdout, self.stderr = rc, out, err
        be, why = bench.docker_availability(which=lambda n: "/x/docker", run=lambda *a, **k: CP(1, "", "Cannot connect"))
        self.assertIsNone(be)
        self.assertIn("daemon", why)

        def run(cmd, **k):
            return CP(0, "") if "image" in cmd or "info" in cmd else CP(0)
        be, why = bench.docker_availability(which=lambda n: "/x/docker", run=run)
        self.assertIsNone(be)
        self.assertIn("never pulls", why)

    def test_docker_image_that_cannot_run_python_is_unmeasurable(self):
        class CP:
            def __init__(self, rc, out="", err=""):
                self.returncode, self.stdout, self.stderr = rc, out, err
        def run(cmd, **k):
            return CP(125, "", "exec: python3: not found") if "run" in cmd else CP(0, "24.0")
        be, why = bench.docker_availability("img:1", which=lambda n: "/x/docker", run=run)
        self.assertIsNone(be)
        self.assertIn("python3", why)

    def test_docker_argv_is_network_none_with_two_mounts_and_no_host_interpreter(self):
        spec = iso.make_spec(tempfile.mkdtemp(), tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, spec.worktree, True)
        self.addCleanup(shutil.rmtree, spec.private_dir, True)
        argv = bench.docker_backend("img:1", "docker").wrap(spec, ["/host/python", "-c", "pass"])
        self.assertEqual(argv[argv.index("docker"):argv.index("docker") + 3], ["docker", "run", "--rm"])
        self.assertEqual(argv[0], "/usr/bin/env")
        self.assertIn("--network=none", argv)
        self.assertEqual(sum(1 for a in argv if a == "-v"), 2)
        self.assertNotIn("/host/python", argv)
        self.assertEqual(argv[-3:], ["img:1", "-c", "pass"])

    def test_docker_client_gets_its_env_but_the_container_does_not(self):
        spec = iso.make_spec(tempfile.mkdtemp(), tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, spec.worktree, True)
        self.addCleanup(shutil.rmtree, spec.private_dir, True)
        with mock.patch.dict(os.environ, {"DOCKER_HOST": "unix:///x/docker.sock", "AWS_SECRET_ACCESS_KEY": "s3cr3t"}):
            argv = bench.docker_backend("img:1", "docker").wrap(spec, ["py", "-c", "pass"])
        i = argv.index("docker")
        self.assertIn("DOCKER_HOST=unix:///x/docker.sock", argv[:i], "the client needs the daemon address")
        self.assertNotIn("DOCKER_HOST=unix:///x/docker.sock", argv[i:], "the container must not receive it")
        self.assertFalse(any("s3cr3t" in a for a in argv), "positive control for the leak check: no secret is forwarded")

    def test_docker_that_cannot_see_the_host_dirs_is_unmeasurable_not_all_blocked(self):
        be = bench.docker_backend("img:1", "docker")
        doc = bench.run_comparison(reps=1, mode="off", docker=(be, ""), mount_probe=lambda b, base: False)
        d = doc["columns"]["docker"]
        self.assertEqual((d["status"], d["attacks"]), ("unmeasurable", None))
        self.assertIn("cannot see host directories", d["reason"])

    def test_fixture_moves_to_home_when_only_the_temp_dir_is_invisible(self):
        seen = []

        def probe(b, base):
            seen.append(base)
            return base == os.path.expanduser("~")
        dead = iso.Backend("docker", lambda spec, argv: ["/nonexistent/binary-xyz"], "img:1")
        doc = bench.run_comparison(reps=1, mode="off", docker=(dead, ""), mount_probe=probe)
        self.assertEqual(seen, [tempfile.gettempdir(), os.path.expanduser("~")])
        self.assertEqual(doc["columns"]["docker"]["status"], "unmeasurable", "the fake backend never runs a child")
        self.assertEqual(doc["columns"]["unisolated"]["status"], "measured")
        self.assertFalse([n for n in os.listdir(os.path.expanduser("~")) if n.startswith("incierge-bench-")],
                         "the world under home is removed afterwards")

    def test_mount_probe_is_false_for_a_command_that_cannot_run(self):
        dead = iso.Backend("docker", lambda spec, argv: ["/nonexistent/binary-xyz"], "img:1")
        base = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, base, True)
        self.assertFalse(bench.docker_can_mount(dead, base))
        ok = iso.Backend("docker", lambda spec, argv: [sys.executable, "-c", "pass"], "img:1")
        self.assertTrue(bench.docker_can_mount(ok, base), "positive control: a command that exits 0 is a visible mount")

    def test_compare_with_docker_unmeasurable_keeps_other_columns(self):
        doc = bench.run_comparison(reps=1, mode="off", docker=(None, "docker executable not found on PATH"))
        self.assertEqual(doc["schema"], "incierge.isolation_compare.v1")
        d = doc["columns"]["docker"]
        self.assertEqual((d["status"], d["p50_ms"], d["p95_ms"], d["attacks"]), ("unmeasurable", None, None, None))
        self.assertIn("not found", d["reason"])
        u = doc["columns"]["unisolated"]
        self.assertEqual(u["status"], "measured")
        self.assertEqual(set(u["attacks"].values()), {"succeeded"}, "positive control: every attack gets through")
        self.assertGreater(u["p50_ms"], 0)
        json.dumps(doc)
        text = bench.render_comparison(doc)
        self.assertIn("unmeasurable", text)

    def test_compare_marks_a_backend_whose_child_does_not_run_as_unmeasurable(self):
        dead = iso.Backend("docker", lambda spec, argv: ["/nonexistent/binary-xyz"])
        doc = bench.run_comparison(reps=1, mode="off", docker=(dead, ""))
        d = doc["columns"]["docker"]
        self.assertEqual(d["status"], "unmeasurable")
        self.assertIsNone(d["p50_ms"])

    def test_compare_cli_writes_json(self):
        out = pathlib.Path(tempfile.mkdtemp(prefix="incierge-bench-")) / "c.json"
        self.addCleanup(shutil.rmtree, str(out.parent), True)
        with mock.patch("sys.stdout"), mock.patch.object(bench, "docker_availability", return_value=(None, "no docker")):
            rc = bench.main(["--compare", "--reps", "1", "--mode", "off", "--out", str(out)])
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(out.read_text())["columns"]["docker"]["status"], "unmeasurable")

    def test_real_docker_blocks_every_attack_when_usable(self):
        be, why = bench.docker_availability()
        if be is None:
            self.skipTest("docker not usable here: " + why)
        doc = bench.run_comparison(reps=1, mode="off", docker=(be, ""))
        d = doc["columns"]["docker"]
        self.assertEqual(d["status"], "measured", d)
        self.assertEqual(set(d["attacks"].values()), {"blocked"})


if __name__ == "__main__":
    unittest.main()
