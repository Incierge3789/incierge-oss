#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Pro commands (src/incierge/pro/, FSL-1.1-Apache-2.0): the license gate and the features behind it."""
import contextlib
import io
import json
import os
import pathlib
import shutil
import sys
import tempfile
import time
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
MALFORMED = "inc_lic_v1_" + "garbage"
from incierge import licensing as lic  # noqa: E402
from incierge.cli import main  # noqa: E402
from incierge.pro import gate, oracles, watch  # noqa: E402

NOW = time.time()
PY = sys.executable
OK = '%s -c "print(\'ok\')"' % PY


def run_cli(argv, env=None):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), mock.patch.dict(os.environ, env or {}, clear=False):
        rc = main(argv)
    return rc, out.getvalue(), err.getvalue()


def pro_env(tier="pro", exp_delta=86400):
    return {"INCIERGE_LICENSE_KEY": g.mint(NOW, tier=tier, exp_delta=exp_delta)}


def trusted():
    return mock.patch.dict(lic.TRUSTED_KEYRING, g.KEYRING)


DECL = {"oracles": [
    {"id": "ORC-slug-idempotent", "kind": "idempotence", "paths": ["slug.py"], "fn": "slug:slugify", "input": "Hello  World"},
    {"id": "ORC-codec-roundtrip", "kind": "roundtrip", "paths": ["codec.py"], "forward": "codec:enc", "inverse": "codec:dec",
     "input": {"$bytes": "00ff10a5"}}]}
SLUG_GOOD = "def slugify(s):\n    return '-'.join(s.lower().split())\n"
SLUG_BROKEN = "def slugify(s):\n    return '-'.join(s.lower().split()) + '-x'\n"
CODEC = "def enc(b):\n    return b.hex()\n\ndef dec(t):\n    return bytes.fromhex(t)\n"


class ProRepo(unittest.TestCase):
    def setUp(self):
        self.repo = g.make_repo({"slug.py": SLUG_GOOD, "codec.py": CODEC,
                                 "incierge.oracles.json": json.dumps(DECL)})
        self.addCleanup(shutil.rmtree, str(self.repo), True)

    def patch_sha(self, rel, text):
        sha = g.commit_file(self.repo, rel, text, "patch")
        g.git(self.repo, "reset", "-q", "--hard", "HEAD~1")
        return sha


class TestGate(unittest.TestCase):
    def test_no_license_refuses_rc_2_naming_the_verify_command_and_the_purchase_link(self):
        env = dict(os.environ)
        env.pop("INCIERGE_LICENSE_KEY", None)
        with mock.patch.dict(os.environ, env, clear=True):
            for argv in (["quarantine", "check", "--sha", "HEAD", "--oracles"],
                         ["rollback", "watch", "--probe", "true", "--known-good", "HEAD"]):
                rc, out, err = run_cli(argv)
                self.assertEqual(rc, 2, argv)
                self.assertIn("incierge license verify", err)
                self.assertIn("https://checkout.stripe.com/c/pay/prctbl_1UintcCWjv1lGxMYaWooK9xh/prctblitm_VkIUMQSKZljBqm", err)
                self.assertEqual(gate.PURCHASE_URL, "https://checkout.stripe.com/c/pay/prctbl_1UintcCWjv1lGxMYaWooK9xh/prctblitm_VkIUMQSKZljBqm")
                self.assertNotIn("PLACEHOLDER", gate.PURCHASE_URL)
                self.assertEqual(out, "", "nothing is run before the gate")

    def test_valid_pro_license_passes_the_gate(self):
        with trusted():
            ok, msg = gate.check_pro(token=g.mint(NOW), now=NOW)
        self.assertTrue(ok, msg)

    def test_negative_controls_each_refuse(self):
        with trusted():
            self.assertFalse(gate.check_pro(token=g.mint(NOW, exp_delta=-5), now=NOW)[0], "expired")
            self.assertFalse(gate.check_pro(token=g.mint(NOW, tier="free"), now=NOW)[0], "tier without Pro")
            self.assertFalse(gate.check_pro(token=MALFORMED, now=NOW)[0], "malformed")
            _pub, other = g.ed_pub_and_sign(b"y" * 32)
            self.assertFalse(gate.check_pro(token=g.mint(NOW, sign=other), now=NOW)[0], "wrong signer")
        self.assertFalse(gate.check_pro(token=g.mint(NOW), now=NOW)[0], "embedded keyring trusts only prod-2026-01")

    def test_a_valid_license_that_the_build_does_not_trust_is_refused_by_the_cli(self):
        rc, _, err = run_cli(["quarantine", "check", "--sha", "HEAD", "--oracles"], env=pro_env())
        self.assertEqual(rc, 2)
        self.assertIn("unknown_key_id", err)


class TestOracleStage(ProRepo):
    def run_oracles(self, sha, checks=()):
        argv = ["quarantine", "check", "--repo", str(self.repo), "--sha", sha, "--oracles", "--json"]
        for c in checks:
            argv += ["--check", c]
        with trusted():
            rc, out, err = run_cli(argv, env=pro_env())
        return rc, json.loads(out), err

    def test_a_harmless_patch_passes(self):
        sha = self.patch_sha("slug.py", SLUG_GOOD + "# harmless\n")
        rc, doc, _ = self.run_oracles(sha)
        self.assertEqual((rc, doc["result"]), (0, "pass"), doc)
        item = doc["items"][0]
        self.assertEqual((item["kind"], item["before"], item["after"]), ("oracle", "held", "held"))

    def test_a_patch_that_breaks_the_invariant_fails(self):
        sha = self.patch_sha("slug.py", SLUG_BROKEN)
        rc, doc, _ = self.run_oracles(sha)
        self.assertEqual((rc, doc["result"]), (1, "fail"), doc)
        self.assertIn("regression", doc["items"][0]["why"])

    def test_the_oracle_runs_only_for_the_paths_the_patch_touches(self):
        sha = self.patch_sha("codec.py", CODEC + "# harmless\n")
        _, doc, _ = self.run_oracles(sha)
        self.assertEqual([i["id"] for i in doc["items"]], ["ORC-codec-roundtrip"])

    def test_nothing_declared_is_unmeasurable(self):
        g.git(self.repo, "rm", "-q", "incierge.oracles.json")
        g.git(self.repo, "commit", "-q", "-m", "drop the declaration")
        sha = self.patch_sha("slug.py", SLUG_GOOD + "# x\n")
        rc, doc, _ = self.run_oracles(sha)
        self.assertEqual((rc, doc["result"]), (2, "unmeasurable"), doc)
        self.assertIn("0 oracles is not a pass", doc["items"][0]["why"])

    def test_declared_but_untouched_and_no_check_is_unmeasurable_not_pass(self):
        sha = self.patch_sha("README.md", "docs only\n")
        rc, doc, _ = self.run_oracles(sha)
        self.assertEqual((rc, doc["result"], doc["items"]), (2, "unmeasurable", []))

    def test_an_oracle_that_cannot_run_is_unmeasurable(self):
        decl = {"oracles": [{"id": "ORC-missing", "kind": "idempotence", "paths": ["slug.py"], "fn": "nomod:nofn", "input": "x"}]}
        g.commit_file(self.repo, "incierge.oracles.json", json.dumps(decl), "declare")
        sha = self.patch_sha("slug.py", SLUG_GOOD + "# x\n")
        rc, doc, _ = self.run_oracles(sha)
        self.assertEqual((rc, doc["result"]), (2, "unmeasurable"), doc)

    def test_a_vacuous_order_check_is_unmeasurable(self):
        decl = {"oracles": [{"id": "ORC-vac", "kind": "order_invariance", "paths": ["slug.py"], "fn": "builtins:sorted",
                             "items": ["a", "a", "a"]}]}
        g.commit_file(self.repo, "incierge.oracles.json", json.dumps(decl), "declare")
        sha = self.patch_sha("slug.py", SLUG_GOOD + "# x\n")
        _, doc, _ = self.run_oracles(sha)
        self.assertEqual(doc["result"], "unmeasurable")
        self.assertIn("vacuous", doc["items"][0]["why"])

    def test_a_patch_cannot_weaken_the_declaration_it_is_judged_by(self):
        # the patch breaks the invariant AND rewrites the declaration so the oracle declares a different input
        weak = {"oracles": [{"id": "ORC-slug-idempotent", "kind": "determinism", "paths": ["slug.py"], "fn": "slug:slugify",
                             "input": "x"}]}
        g.commit_file(self.repo, "slug.py", SLUG_BROKEN, "broken")
        g.commit_file(self.repo, "incierge.oracles.json", json.dumps(weak), "weaken")
        sha = g.git(self.repo, "rev-parse", "HEAD")
        g.git(self.repo, "reset", "-q", "--hard", "HEAD~2")
        # one range covering both commits: the base declaration (idempotence) wins over the patched one (determinism)
        argv = ["quarantine", "check", "--repo", str(self.repo), "--range", "HEAD..%s" % sha, "--oracles", "--json"]
        with trusted():
            rc, out, _ = run_cli(argv, env=pro_env())
        doc = json.loads(out)
        self.assertEqual((rc, doc["result"]), (1, "fail"), doc)

    def test_select_specs_base_wins_and_unselected_paths_are_dropped(self):
        base = {"oracles": [{"id": "A", "kind": "idempotence", "paths": ["x/*.py"]}]}
        tree = {"oracles": [{"id": "A", "kind": "determinism", "paths": ["x/*.py"]}, {"id": "B", "kind": "determinism", "paths": ["y/*.py"]}]}
        sel = oracles.select_specs(base, tree, ["x/a.py"])
        self.assertEqual([(s["id"], s["kind"]) for s in sel["specs"]], [("A", "idempotence")])
        self.assertEqual(sel["declared"], 2)

    def test_oracle_kinds_have_a_false_side(self):
        self.assertFalse(oracles.check_idempotence(lambda s: s + "x", "a")[0])
        self.assertTrue(oracles.check_idempotence(lambda s: s.strip(), " a ")[0])
        self.assertFalse(oracles.check_roundtrip(lambda b: b, lambda b: b + b"x", b"a")[0])
        held, _v, differed = oracles.check_order_invariance(lambda xs: xs[0], ["a", "b", "c", "d"])
        self.assertFalse(held and differed == 0, "first-element is order sensitive")
        self.assertFalse(oracles.check_conservation("Order ABC-123 total 4500 on 2026-01-02", "summary", "summary", 0.8)[0])
        self.assertTrue(oracles.check_conservation("Order ABC-123 total 4500 on 2026-01-02", "ABC-123 4500 2026-01-02", "summary", 0.8)[0])
        self.assertFalse(oracles.check_metamorphic(lambda t: t.upper() if "\r" in t else t, "a\nb")[0])
        self.assertTrue(oracles.check_metamorphic(lambda t: " ".join(t.split()), "a\nb  c")[0])


class TestWatch(unittest.TestCase):
    def setUp(self):
        self.home = tempfile.mkdtemp(prefix="incierge-home-")
        self.addCleanup(shutil.rmtree, self.home, True)
        patcher = mock.patch.dict(os.environ, {"INCIERGE_HOME": self.home})
        patcher.start()
        self.addCleanup(patcher.stop)
        self.repo = g.make_repo({"state.txt": "ok\n"})
        self.addCleanup(shutil.rmtree, str(self.repo), True)
        self.good = g.git(self.repo, "rev-parse", "HEAD")
        self.probe = '%s -c "import sys; sys.exit(0 if open(\'state.txt\').read().strip()==\'ok\' else 1)"' % PY

    def test_watch_tracks_known_good_and_rolls_back_a_later_failure(self):
        docs = []
        calls = {"n": 0}

        def sleeper(_s):
            calls["n"] += 1
            if calls["n"] == 1:                       # between cycle 1 and 2 a bad deploy lands
                g.commit_file(self.repo, "state.txt", "broken\n", "bad deploy")

        rc = watch.watch(self.repo, probe=self.probe, interval=0, known_good=self.good, max_cycles=2, sleep=sleeper,
                         emit=docs.append)
        self.assertEqual([d["state"] for d in docs], ["ok", "recovered"])
        self.assertEqual(docs[0]["known_good_recorded"], self.good)
        self.assertEqual(rc, 3)
        self.assertEqual(g.git(self.repo, "rev-parse", "HEAD"), self.good)

    def test_watch_without_any_known_good_is_unmeasurable(self):
        docs = []
        rc = watch.watch(self.repo, probe=self.probe, interval=0, max_cycles=1, emit=docs.append)
        self.assertEqual((rc, docs[0]["state"]), (2, "unmeasurable"))

    def test_cli_watch_with_a_pro_license(self):
        with trusted():
            rc, out, _ = run_cli(["rollback", "watch", "--repo", str(self.repo), "--known-good", self.good, "--probe", self.probe,
                                  "--interval", "0", "--max-cycles", "1"], env=pro_env())
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(out.strip().splitlines()[-1])["state"], "ok")

    def test_cli_watch_with_an_expired_license_is_refused(self):
        with trusted():
            rc, _out, err = run_cli(["rollback", "watch", "--repo", str(self.repo), "--known-good", self.good, "--probe", self.probe,
                                     "--max-cycles", "1"], env=pro_env(exp_delta=-5))
        self.assertEqual(rc, 2)
        self.assertIn("expired", err)


class TestLicenseFile(unittest.TestCase):
    def test_the_pro_directory_carries_its_own_license(self):
        pro = pathlib.Path(oracles.__file__).parent
        text = (pro / "LICENSE-FSL").read_text(encoding="utf-8")
        self.assertIn("FSL-1.1-Apache-2.0", text)
        for py in sorted(pro.glob("*.py")):
            head = py.read_text(encoding="utf-8")[:600]
            self.assertIn("FSL-1.1-Apache-2.0", head, "%s must carry the FSL header" % py.name)


if __name__ == "__main__":
    unittest.main()
