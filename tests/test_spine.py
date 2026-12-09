#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""tests/test_spine.py - Scoped State Spine: a hash-chained record of rejected / verified / failure facts.

Controls: pass (an intact chain verifies and projects, rc 0), fail (every kind of tamper is rc 1 and names the first bad
seq; no projection is made from a tampered chain) and unmeasurable (a missing, empty or unreadable spine, a bad argument
or a budget too small to hold anything is rc 2, never a pass). Two mutation controls break the chain check and the
relevance score in a copy of the module and require the controls to go red.
"""
import contextlib
import io
import json
import math
import os
import pathlib
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from incierge import spine, wag  # noqa: E402
from incierge.cli import main  # noqa: E402
from incierge.guard.mcp_server import dispatch_guard_tool, handle_guard_jsonrpc  # noqa: E402


def run(argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = main(argv)
    return rc, out.getvalue(), err.getvalue()


def tokens(text):
    return math.ceil(len(text.strip()) / 3)


class Work(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.dir = pathlib.Path(self._tmp.name)
        self.file = str(self.dir / "spine.jsonl")

    def add(self, kind, text, paths, *extra):
        argv = ["spine", "append", "--file", self.file, "--kind", kind, "--text", text, "--paths", paths, "--json"] + list(extra)
        return run(argv)

    def seed(self):
        """Five rows: three rejected / failure and two verified, over src/ and docs/."""
        self.add("rejected", "caching the parse result broke reload", "src/app/parse.py", "--ts", "t1")
        self.add("verified", "unit tests pass for the parser", "src/app/parse.py", "--cmd", "python -m pytest tests/test_parse.py", "--rc", "0", "--ts", "t2")
        self.add("failure", "KeyError on empty config", "src/app/config.py,src/app/parse.py", "--signature", "KeyError: ''", "--ts", "t3")
        self.add("rejected", "global lock in the loader", "src/lib/loader.py", "--ts", "t4")
        self.add("verified", "docs build is clean", "docs/guide.md", "--cmd", "make docs", "--rc", "0", "--ts", "t5")

    def lines(self):
        return pathlib.Path(self.file).read_bytes().split(b"\n")[:-1]

    def rewrite(self, lines):
        pathlib.Path(self.file).write_bytes(b"\n".join(lines) + b"\n")


class TestAppendAndVerify(Work):
    def test_append_builds_a_chain_that_verifies_rc0(self):
        self.seed()
        rc, out, _ = run(["spine", "verify", "--file", self.file, "--json"])
        doc = json.loads(out)
        self.assertEqual(rc, 0)
        self.assertIs(doc["ok"], True)
        self.assertEqual(doc["count"], 5)
        rows = [json.loads(x) for x in self.lines()]
        self.assertEqual([r["seq"] for r in rows], [1, 2, 3, 4, 5])
        self.assertEqual(rows[0]["prev"], "0" * 64)
        self.assertEqual(rows[1]["prev"], rows[0]["hash"])
        self.assertEqual(rows[0]["hash"], spine.row_hash(rows[0]))
        self.assertEqual(doc["head"], rows[-1]["hash"])
        self.assertEqual(rows[1]["rc"], 0)
        self.assertEqual(rows[1]["cmd"], "python -m pytest tests/test_parse.py")
        self.assertEqual(rows[2]["paths"], ["src/app/config.py", "src/app/parse.py"])

    def test_no_crlf_in_the_hashed_bytes(self):
        self.seed()
        self.assertNotIn(b"\r", pathlib.Path(self.file).read_bytes())

    def test_rows_are_written_through_a_binary_descriptor_on_a_text_mode_platform(self):
        # Windows opens a descriptor in text mode unless O_BINARY is given, and then writes CRLF. Simulate that platform.
        flag, modes = 0x40000, {}
        real_open, real_write = os.open, os.write
        real_binary = getattr(os, "O_BINARY", 0)   # on Windows the real descriptor must stay binary, or the OS adds CR itself

        def fake_open(path, flags, mode=0o777):
            fd = real_open(path, (flags & ~flag) | real_binary, mode)
            modes[fd] = bool(flags & flag)            # True: a binary descriptor
            return fd

        def fake_write(fd, data):
            binary = modes.get(fd, True)
            return real_write(fd, data if binary else data.replace(b"\n", b"\r\n"))
        with mock.patch.object(os, "O_BINARY", flag, create=True), mock.patch.object(os, "open", fake_open), \
                mock.patch.object(os, "write", fake_write):
            self.seed()
        self.assertTrue(modes)
        self.assertTrue(any(modes.values()))
        self.assertNotIn(b"\r", pathlib.Path(self.file).read_bytes())
        self.assertEqual(spine.verify_file(pathlib.Path(self.file))["ok"], True)

    def test_a_text_mode_descriptor_is_what_the_simulation_catches(self):   # negative control for the test above
        real_open, real_write = os.open, os.write
        with mock.patch.object(os, "write", lambda fd, d: real_write(fd, d.replace(b"\n", b"\r\n"))):
            self.seed()
        self.assertIn(b"\r", pathlib.Path(self.file).read_bytes())

    def test_paths_are_normalized_and_foreign_ones_refused(self):
        rc, out, _ = self.add("rejected", "x", ".\\src\\a.py,src//b.py/")
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(self.lines()[0])["paths"], ["src/a.py", "src/b.py"])
        for bad in ("../x.py", "/etc/passwd", "C:/x.py", "a/../../x"):
            rc, _, _ = self.add("rejected", "x", bad)
            self.assertEqual(rc, 2, bad)
        self.assertEqual(len(self.lines()), 1)

    def test_a_row_without_its_required_fields_is_rc2_and_not_written(self):
        cases = [("verified", "t", "a.py", []), ("failure", "t", "a.py", []), ("rejected", "t", "", []),
                 ("verified", "t", "a.py", ["--cmd", "x", "--rc", "300"])]
        for kind, text, paths, extra in cases:
            rc, out, _ = self.add(kind, text, paths, *extra)
            self.assertEqual(rc, 2, (kind, extra))
            self.assertIs(json.loads(out)["ok"], False)
        self.assertFalse(os.path.exists(self.file))

    def test_verify_missing_empty_and_unreadable_are_rc2(self):
        rc, out, _ = run(["spine", "verify", "--file", self.file, "--json"])
        self.assertEqual(rc, 2)
        self.assertEqual(json.loads(out)["reason"], "unmeasurable")
        pathlib.Path(self.file).write_bytes(b"")
        rc, _, _ = run(["spine", "verify", "--file", self.file, "--json"])
        self.assertEqual(rc, 2)
        pathlib.Path(self.file).write_bytes(b"\n\n")
        rc, _, _ = run(["spine", "verify", "--file", self.file, "--json"])
        self.assertEqual(rc, 2)
        rc, _, _ = run(["spine", "verify", "--file", str(self.dir), "--json"])  # a directory is not readable as a spine
        self.assertEqual(rc, 2)

    def test_every_tamper_is_rc1_with_the_first_bad_seq(self):
        self.seed()
        good = self.lines()

        def expect_tamper(lines, seq, word):
            self.rewrite(lines)
            rc, out, _ = run(["spine", "verify", "--file", self.file, "--json"])
            doc = json.loads(out)
            self.assertEqual(rc, 1, word)
            self.assertIs(doc["ok"], False)
            self.assertEqual(doc["bad_seq"], seq, word)
            self.assertIn(word, doc["reason"])

        edited = json.loads(good[2])
        edited["text"] = "something else"
        expect_tamper(good[:2] + [json.dumps(edited, sort_keys=True, separators=(",", ":")).encode()] + good[3:], 3, "hash_mismatch")
        expect_tamper(good[:1] + good[2:], 2, "seq_mismatch")  # deleted row
        expect_tamper([good[0], good[2], good[1]] + good[3:], 2, "seq_mismatch")  # reordered
        forked = json.loads(good[3])
        forked["prev"] = json.loads(good[1])["hash"]
        forked["hash"] = spine.row_hash(forked)  # a forger who also fixes the hash still breaks the chain at the fork
        expect_tamper(good[:3] + [json.dumps(forked, sort_keys=True, separators=(",", ":")).encode()] + good[4:], 4, "prev_mismatch")
        bad_hash = json.loads(good[4])
        bad_hash["hash"] = "0" * 64
        expect_tamper(good[:4] + [json.dumps(bad_hash, sort_keys=True, separators=(",", ":")).encode()], 5, "hash_mismatch")
        expect_tamper(good[:4] + [b"{not json"], 5, "bad_json")
        pathlib.Path(self.file).write_bytes(b"\n".join(good))  # the last row has no newline: cut short
        rc, out, _ = run(["spine", "verify", "--file", self.file, "--json"])
        self.assertEqual(rc, 1)
        self.assertEqual(json.loads(out)["bad_seq"], 5)

    def test_expect_head_detects_a_cut_off_tail(self):
        self.seed()
        head = json.loads(run(["spine", "verify", "--file", self.file, "--json"])[1])["head"]
        rc, _, _ = run(["spine", "verify", "--file", self.file, "--expect-head", head, "--json"])
        self.assertEqual(rc, 0)
        self.rewrite(self.lines()[:4])
        rc, out, _ = run(["spine", "verify", "--file", self.file, "--expect-head", head, "--json"])
        self.assertEqual(rc, 1)
        self.assertIn("head_mismatch", json.loads(out)["reason"])

    def test_append_never_extends_a_broken_chain(self):
        self.seed()
        lines = self.lines()
        self.rewrite(lines[:1] + lines[2:])
        before = pathlib.Path(self.file).read_bytes()
        rc, out, _ = self.add("rejected", "more", "src/x.py")
        self.assertEqual(rc, 1)
        self.assertEqual(json.loads(out)["bad_seq"], 2)
        self.assertEqual(pathlib.Path(self.file).read_bytes(), before)

    def test_concurrent_appenders_never_fork_the_chain(self):
        results = []

        def work(i):
            r = spine.append_row(pathlib.Path(self.file), "rejected", "attempt %d" % i, ["src/a%d.py" % i], ts="t")
            results.append(r["ok"])

        threads = [threading.Thread(target=work, args=(i,)) for i in range(12)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(results.count(True), 12)
        rc, out, _ = run(["spine", "verify", "--file", self.file, "--json"])
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(out)["count"], 12)

    def test_workload_provenance_keeps_iss_sub_kid_and_no_token(self):
        secret = wag.generate_secret("EdDSA")
        signer = wag.Signer("EdDSA", secret)
        token = wag.issue_wag(signer, iss="issuer.example", sub="worker-7", aud="spine-test", ttl=300)
        tok = self.dir / "t.jwt"
        tok.write_text(token, encoding="utf-8")
        jwks = self.dir / "jwks.json"
        jwks.write_text(wag.export_jwks([signer]), encoding="utf-8")
        common = ["--token-file", str(tok), "--jwks", str(jwks), "--aud", "spine-test", "--trusted-iss", "issuer.example"]
        rc, _, _ = self.add("rejected", "tried it", "src/a.py", *common)
        self.assertEqual(rc, 0)
        raw = pathlib.Path(self.file).read_bytes().decode("utf-8")
        row = json.loads(raw.strip())
        self.assertEqual(row["workload"], {"iss": "issuer.example", "sub": "worker-7", "kid": signer.kid})
        self.assertNotIn(token, raw)
        self.assertNotIn(token.split(".")[-1], raw)
        # a rejected assertion (untrusted issuer) is rc 1 and writes nothing
        rc, out, _ = self.add("rejected", "again", "src/a.py", "--token-file", str(tok), "--jwks", str(jwks), "--aud", "spine-test",
                              "--trusted-iss", "someone.else")
        self.assertEqual(rc, 1)
        self.assertEqual(len(self.lines()), 1)
        # an unreadable token file is rc 2
        rc, _, _ = self.add("rejected", "again", "src/a.py", "--token-file", str(self.dir / "nope"), "--jwks", str(jwks),
                            "--aud", "spine-test", "--trusted-iss", "issuer.example")
        self.assertEqual(rc, 2)


class TestProject(Work):
    def project(self, paths, *extra):
        rc, out, _ = run(["spine", "project", "--file", self.file, "--paths", paths, "--json"] + list(extra))
        return rc, json.loads(out), out

    def test_relevance_order_exact_then_same_dir_then_ancestor_and_rejected_first(self):
        self.seed()
        rc, doc, _ = self.project("src/app/parse.py")
        self.assertEqual(rc, 0)
        ids = [r["id"] for r in doc["rows"]]
        # exact: S3 (failure, newest class-0 first), S1 (rejected), then S2 (verified); same dir src/app: S3 already listed;
        # src/lib/loader.py and docs/guide.md are not relevant
        self.assertEqual(ids, ["S3", "S1", "S2"])
        self.assertEqual(doc["relevant"], 3)
        self.assertEqual(doc["omitted"], 0)
        self.assertEqual(doc["rows"][0]["kind"], "failure")
        self.assertEqual(doc["rows"][0]["path"], "src/app/parse.py")

    def test_score_values(self):
        self.assertEqual(spine.score_pair("a/b.py", "a/b.py"), 4)
        self.assertEqual(spine.score_pair("a/c.py", "a/b.py"), 3)
        self.assertEqual(spine.score_pair("a", "a/b/c.py"), 2)
        self.assertEqual(spine.score_pair("a/b/c.py", "a"), 1)
        self.assertEqual(spine.score_pair("x/y.py", "a/b.py"), 0)
        self.assertEqual(spine.score_pair("top.py", "other.py"), 3)

    def test_same_dir_ranks_above_ancestor_and_descendant_and_newest_first(self):
        for i, (kind, p) in enumerate([("rejected", "src"), ("rejected", "src/app/z.py"), ("rejected", "src/app/q.py"),
                                       ("rejected", "src/app/deep/x.py"), ("rejected", "src/app/w.py")]):
            self.add(kind, "row %d" % i, p, "--ts", "t")
        rc, doc, _ = self.project("src/app/q.py,src/app/deep")
        self.assertEqual(rc, 0)
        # exact q.py (S3) 4; then same dir with q.py: w.py S5 and z.py S2 (3, newest first); S4 is descendant of deep? it is
        # src/app/deep/x.py inside the changed dir src/app/deep (1) but same dir as nothing, and src (S1) is an ancestor (2)
        self.assertEqual([r["id"] for r in doc["rows"]], ["S3", "S5", "S2", "S1", "S4"])

    def test_directory_argument_matches_descendants(self):
        self.seed()
        rc, doc, _ = self.project("src/lib/")
        self.assertEqual([r["id"] for r in doc["rows"]], ["S4"])

    def test_no_relevant_rows_on_a_valid_chain_is_rc0_with_an_empty_list(self):
        self.seed()
        rc, doc, _ = self.project("unrelated/file.py")
        self.assertEqual(rc, 0)
        self.assertEqual(doc["rows"], [])
        self.assertEqual(doc["relevant"], 0)
        self.assertEqual(doc["count"], 5)

    def test_budget_is_a_hard_ceiling_and_rows_are_omitted_not_cut(self):
        for i in range(30):
            self.add("rejected", "attempt %d failed because the long explanation goes on and on %s" % (i, "x" * 60), "src/app/m.py")
        for budget in (300, 150, 80):
            rc, doc, out = self.project("src/app/m.py", "--budget", str(budget))
            self.assertEqual(rc, 0)
            self.assertLessEqual(tokens(out), budget)
            self.assertEqual(doc["relevant"], 30)
            self.assertEqual(doc["omitted"], 30 - len(doc["rows"]))
            if budget >= 150:
                self.assertGreater(len(doc["rows"]), 0)
        rc, small, _ = self.project("src/app/m.py", "--budget", "80")
        rc, big, _ = self.project("src/app/m.py", "--budget", "300")
        self.assertLess(len(small["rows"]), len(big["rows"]))
        # the newest row (highest seq) is the first kept
        self.assertEqual(big["rows"][0]["id"], "S30")

    def test_budget_too_small_or_invalid_is_rc2(self):
        self.seed()
        for b in ("5", "0", "-3"):
            rc, doc, _ = self.project("src/app/parse.py", "--budget", b)
            self.assertEqual(rc, 2, b)
            self.assertIs(doc["ok"], False)

    def test_tampered_chain_gives_rc1_and_no_projection(self):
        self.seed()
        lines = self.lines()
        edited = json.loads(lines[0])
        edited["text"] = "edited"
        lines[0] = json.dumps(edited, sort_keys=True, separators=(",", ":")).encode()
        self.rewrite(lines)
        rc, doc, _ = self.project("src/app/parse.py")
        self.assertEqual(rc, 1)
        self.assertIs(doc["ok"], False)
        self.assertNotIn("rows", doc)
        self.assertEqual(doc["bad_seq"], 1)

    def test_missing_empty_spine_or_no_paths_is_rc2(self):
        rc, doc, _ = self.project("a.py")
        self.assertEqual(rc, 2)
        pathlib.Path(self.file).write_bytes(b"")
        rc, doc, _ = self.project("a.py")
        self.assertEqual(rc, 2)
        rc, _, _ = run(["spine", "project", "--file", self.file, "--json"])
        self.assertEqual(rc, 2)

    def test_text_output_lists_rows(self):
        self.seed()
        rc, out, _ = run(["spine", "project", "--file", self.file, "--paths", "docs/guide.md"])
        self.assertEqual(rc, 0)
        self.assertIn("S5 verified docs/guide.md: docs build is clean", out)


class TestPrescription(Work):
    def check(self, argv, rc):
        got, out, _ = run(argv + ["--prescription"])
        doc = json.loads(out)
        self.assertEqual(got, rc)
        self.assertEqual(doc["rc"], rc)
        self.assertEqual(sorted(doc), ["changed_paths", "failed_check", "minimal_repro", "next_step", "rc", "result"])
        self.assertLessEqual(tokens(out), 300)
        return doc

    def test_pass_fail_unmeasurable_prescriptions(self):
        self.seed()
        doc = self.check(["spine", "verify", "--file", self.file], 0)
        self.assertEqual(doc["result"], "pass")
        doc = self.check(["spine", "project", "--file", self.file, "--paths", "src/app/parse.py"], 0)
        self.assertEqual(doc["result"], "pass")
        lines = self.lines()
        self.rewrite(lines[:1] + lines[2:])
        doc = self.check(["spine", "verify", "--file", self.file], 1)
        self.assertEqual((doc["result"], doc["failed_check"]), ("fail", "spine.verify"))
        self.assertIn("seq 2", doc["next_step"])
        doc = self.check(["spine", "project", "--file", self.file, "--paths", "a.py"], 1)
        self.assertEqual(doc["failed_check"], "spine.verify")
        doc = self.check(["spine", "verify", "--file", str(self.dir / "absent.jsonl")], 2)
        self.assertEqual((doc["result"], doc["failed_check"]), ("unmeasurable", "spine.verify"))

    def test_adversarial_huge_input_stays_inside_300_tokens(self):
        long_name = "d" * 3000
        self.check(["spine", "verify", "--file", str(self.dir / long_name)], 2)
        self.check(["spine", "project", "--file", str(self.dir / long_name), "--paths", ",".join("p%d/%s" % (i, "x" * 200) for i in range(60))], 2)
        self.seed()
        self.add("rejected", "y" * 5000, ",".join("src/f%d.py" % i for i in range(15)))
        lines = self.lines()
        self.rewrite(lines[:2] + lines[3:])
        self.check(["spine", "project", "--file", self.file, "--paths", "z" * 4000], 2)  # a path that long is refused
        self.check(["spine", "project", "--file", self.file, "--paths", "src/a.py"], 1)


class TestGuardTool(Work):
    def call(self, **arguments):
        return dispatch_guard_tool(self.dir, "incierge_spine_project", arguments)

    def test_tool_projects_and_refuses_a_tampered_chain(self):
        self.seed()
        out = self.call(paths=["src/app/parse.py"], file="spine.jsonl")
        self.assertIs(out["isError"], False)
        self.assertEqual([r["id"] for r in out["result"]["rows"]], ["S3", "S1", "S2"])
        lines = self.lines()
        self.rewrite(lines[:1] + lines[2:])
        out = self.call(paths=["src/app/parse.py"], file="spine.jsonl")
        self.assertIs(out["isError"], True)
        self.assertNotIn("rows", out["result"])

    def test_tool_is_read_only_and_missing_spine_is_an_error_with_a_prescription(self):
        before = sorted(os.listdir(self.dir))
        resp = handle_guard_jsonrpc(self.dir, {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                               "params": {"name": "incierge_spine_project", "arguments": {"paths": ["a.py"]}}})
        self.assertEqual(sorted(os.listdir(self.dir)), before)
        self.assertIs(resp["result"]["isError"], True)
        body = json.loads(resp["result"]["content"][0]["text"])
        self.assertEqual(body["prescription"]["result"], "unmeasurable")
        self.assertEqual(body["prescription"]["rc"], 2)
        self.assertLessEqual(tokens(json.dumps(body["prescription"], separators=(",", ":"))), 300)
        listing = handle_guard_jsonrpc(self.dir, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        self.assertIn("incierge_spine_project", [t["name"] for t in listing["result"]["tools"]])


class TestMutations(Work):
    """Break the chain check and the relevance score in a copy of the module; the controls must go red, and green again
    on the unmodified copy (a control that cannot fail proves nothing)."""

    def run_copy(self, mutate):
        src = (SRC / "incierge" / "spine.py").read_text(encoding="utf-8")
        if mutate:
            old, new = mutate
            self.assertEqual(src.count(old), 1, old)
            src = src.replace(old, new)
        mod = self.dir / "spine_copy.py"
        mod.write_text(src, encoding="utf-8")
        probe = self.dir / "probe.py"
        probe.write_text(PROBE, encoding="utf-8")
        env = dict(os.environ, PYTHONPATH=str(SRC))
        r = subprocess.run([sys.executable, str(probe), str(mod), str(self.dir / "p.jsonl")], capture_output=True, text=True, env=env)
        return r.returncode, r.stdout + r.stderr

    def test_unmodified_copy_is_green(self):
        rc, out = self.run_copy(None)
        self.assertEqual(rc, 0, out)

    def test_chain_check_mutations_go_red(self):
        for old, new in (('h != row_hash(row)', 'False'), ('row.get("prev") != prev', 'False'),
                         ('row.get("seq") != pos or', 'False and'), ('if tail:', 'if False:')):
            rc, out = self.run_copy((old, new))
            self.assertNotEqual(rc, 0, old)
            self.assertIn("CHAIN", out, old)

    def test_relevance_mutations_go_red(self):
        for old, new in (('        return 4\n    if posixpath.dirname', '        return 1\n    if posixpath.dirname'),
                         ('        return 3\n    if changed and', '        return 0\n    if changed and'),
                         ('key=lambda t: (-t[0], t[1], -t[2])', 'key=lambda t: (-t[0], t[1], t[2])'),
                         ('key=lambda t: (-t[0], t[1], -t[2])', 'key=lambda t: (-t[0], -t[1], -t[2])')):
            rc, out = self.run_copy((old, new))
            self.assertNotEqual(rc, 0, old)
            self.assertIn("RELEVANCE", out, old)


PROBE = r'''
import importlib.util, json, pathlib, sys
spec = importlib.util.spec_from_file_location("spine_copy", sys.argv[1])
m = importlib.util.module_from_spec(spec); sys.modules["spine_copy"] = m; spec.loader.exec_module(m)
p = pathlib.Path(sys.argv[2])
for i, (k, t, ps) in enumerate([("rejected", "a", ["src/q.py"]), ("verified", "b", ["src/q.py"]), ("rejected", "c", ["src/z.py"]),
                                ("rejected", "d", ["src"]), ("rejected", "e", ["src/deep/x.py"]), ("rejected", "f", ["src/y.py"])]):
    kw = {"cmd": "c", "rc": 0} if k == "verified" else {}
    assert m.append_row(p, k, t, ps, ts="t", **kw)["ok"]
bad = []
if not m.verify_file(p)["ok"]:
    bad.append("CHAIN: intact chain rejected")
lines = p.read_bytes().split(b"\n")[:-1]
def fails(ls):
    p.write_bytes(b"\n".join(ls) + b"\n")
    return not m.verify_file(p)["ok"]
e = json.loads(lines[1]); e["text"] = "zz"
if not fails(lines[:1] + [json.dumps(e, sort_keys=True, separators=(",", ":")).encode()] + lines[2:]): bad.append("CHAIN: edited row accepted")
if not fails(lines[:1] + lines[2:]): bad.append("CHAIN: deleted row accepted")
if not fails([lines[0], lines[2], lines[1]] + lines[3:]): bad.append("CHAIN: reordered rows accepted")
f = json.loads(lines[3]); f["prev"] = json.loads(lines[0])["hash"]; f["hash"] = m.row_hash(f)
if not fails(lines[:3] + [json.dumps(f, sort_keys=True, separators=(",", ":")).encode()] + lines[4:]): bad.append("CHAIN: forked prev accepted")
lone = p.with_name("lone.jsonl")
lone.write_bytes(m.encode_row(m.build_row(2, m.GENESIS, "rejected", ["a.py"], "x", "t")))
if m.verify_file(lone)["ok"]: bad.append("CHAIN: a first row numbered 2 accepted")
lone.write_bytes(m.encode_row(m.build_row(1, m.GENESIS, "rejected", ["a.py"], "x", "t"))[:-1])
if m.verify_file(lone)["ok"]: bad.append("CHAIN: a row cut short accepted")
p.write_bytes(b"\n".join(lines) + b"\n")
doc = m.project_file(p, ["src/q.py"], 300)
ids = [r["id"] for r in doc["rows"]]
if ids != ["S1", "S2", "S6", "S3", "S4"]: bad.append("RELEVANCE: single-path order wrong: %s" % ids)
doc = m.project_file(p, ["src/z.py", "src/deep"], 300)
ids = [r["id"] for r in doc["rows"]]
if ids != ["S3", "S6", "S1", "S2", "S4", "S5"]: bad.append("RELEVANCE: two-path order wrong: %s" % ids)
if bad:
    print("\n".join(bad)); sys.exit(1)
'''


if __name__ == "__main__":
    unittest.main()
