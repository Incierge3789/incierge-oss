#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""tests/test_v050_pipeline.py - the v0.5.0 modules chained in one temporary git repository.

spec decompose -> a commit -> blind-check pack (decomposed items + probe results) -> keygen / sign / verify -> spec coverage
against the packet and the receipt; and spine append / verify / project for the changed path. Every step has a positive
control (rc 0), a negative control (rc 1, asserted ``== 1``) and an unmeasurable control (rc 2, never read as a pass)."""
import base64
import contextlib
import io
import json
import pathlib
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve().parent
SRC = HERE.parent / "src"
for p in (str(SRC), str(HERE)):
    if p not in sys.path:
        sys.path.insert(0, p)

import _gitrepo as g  # noqa: E402
import gen_blind_vectors as gen  # noqa: E402
from incierge import wag  # noqa: E402
from incierge.cli import main  # noqa: E402

SPEC = """# Greeting
1. The greeting file `app/greet.txt` says hello world.
2. The farewell line is added to the greeting.

## Acceptance
- greet.txt contains the hello world line
"""
UNCOVERED_SPEC = SPEC + "3. The zebra migration finishes quarantine telemetry.\n"


def run(argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = main(argv)
    return rc, out.getvalue()


def js(text):
    return json.loads(text) if text.strip() else {}


class Pipeline(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory()
        cls.dir = pathlib.Path(cls._tmp.name)
        cls.repo = g.make_repo({"app/greet.txt": "hello\n"})
        cls.base = g.git(cls.repo, "rev-parse", "HEAD")
        cls.spec = cls.dir / "SPEC.md"
        cls.spec.write_text(SPEC, encoding="utf-8")
        rc, so = run(["spec", "decompose", "--file", str(cls.spec)])
        assert rc == 0, so
        cls.items = [i for i in js(so)["items"] if i["kind"] in ("requirement", "acceptance")]
        cls.head = g.commit_file(cls.repo, "app/greet.txt", "hello world\nfarewell\n", msg="greeting")
        priv, pub = gen.hybrid("pipeline/1")
        cls.priv, cls.pub = cls.dir / "k.json", cls.dir / "k.pub"
        cls.priv.write_text(json.dumps(priv), encoding="utf-8")
        cls.pub.write_text(json.dumps(pub), encoding="utf-8")
        cls.signer = gen.wag_signer("pipeline/wag")
        cls.wag_key = cls.dir / "wag.key"
        cls.wag_key.write_text(gen.seed("pipeline/wag").hex() + "\n", encoding="ascii")
        cls.jwks = cls.dir / "jwks.json"
        cls.jwks.write_text(wag.export_jwks([cls.signer]), encoding="utf-8")

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()

    def put(self, name, text):
        p = self.dir / name
        p.write_text(text, encoding="utf-8")
        return str(p)

    def pack(self, probes_rc=0):
        items = [{"id": i["id"], "kind": i["kind"], "text": i["text"]} for i in self.items]
        probes = [{"id": i["id"], "rc": probes_rc} for i in self.items]
        out = str(self.dir / ("packet-%d.json" % probes_rc))
        rc, _ = run(["blind-check", "pack", "--repo", str(self.repo), "--base", self.base, "--head", self.head,
                     "--items", self.put("items.json", json.dumps(items)), "--probe-results", self.put("probes.json", json.dumps(probes)),
                     "--out", out, "--json"])
        return rc, out

    def sign(self, packet):
        out = str(self.dir / ("receipt-%s.json" % pathlib.Path(packet).stem))
        rc, _ = run(["blind-check", "sign", "--packet", packet, "--hybrid-key", str(self.priv), "--out", out, "--json",
                     "--wag-key", str(self.wag_key), "--iss", gen.ISS, "--sub", gen.SUB])
        return rc, out

    def verify(self, receipt, packet):
        rc, so = run(["blind-check", "verify", "--receipt", receipt, "--packet", packet, "--hybrid-pub", str(self.pub),
                      "--jwks", str(self.jwks), "--trusted-iss", gen.ISS, "--json"])
        return rc, js(so)

    def test_decomposed_items_are_stable(self):
        self.assertEqual(len(self.items), 3)
        rc, so = run(["spec", "decompose", "--file", str(self.spec)])
        self.assertEqual([i["id"] for i in js(so)["items"] if i["kind"] in ("requirement", "acceptance")], [i["id"] for i in self.items])
        self.assertEqual(run(["spec", "decompose", "--file", str(self.dir / "absent.md")])[0], 2)   # unmeasurable control

    def test_pack_sign_verify_round_trip(self):
        rc, packet = self.pack()
        self.assertEqual(rc, 0)
        rc, receipt = self.sign(packet)
        self.assertEqual(rc, 0)
        rc, doc = self.verify(receipt, packet)
        self.assertEqual((rc, doc["result"], doc["verdict"]), (0, "pass", "pass"))

    def test_tampered_diff_byte_is_rc_1(self):
        _, packet = self.pack()
        _, receipt = self.sign(packet)
        doc = json.loads(pathlib.Path(packet).read_text(encoding="utf-8"))
        raw = bytearray(base64.b64decode(doc["diff_b64"]))
        raw[-3] ^= 0x01                                                    # one byte of the diff
        doc["diff_b64"] = base64.b64encode(bytes(raw)).decode("ascii")
        rc, out = self.verify(receipt, self.put("tampered.json", json.dumps(doc)))
        self.assertEqual(rc, 1, out)                                       # negative control
        self.assertNotEqual(out.get("result"), "pass")

    def test_failing_probe_is_rc_1_and_missing_packet_is_rc_2(self):
        rc, packet = self.pack(probes_rc=1)
        self.assertEqual(rc, 1)                                            # negative control: a failed probe
        _, receipt = self.sign(packet)
        self.assertEqual(self.verify(receipt, packet)[0], 1)
        self.assertEqual(self.verify(receipt, str(self.dir / "absent.json"))[0], 2)   # unmeasurable control

    def test_spec_coverage_against_the_receipt(self):
        _, packet = self.pack()
        _, receipt = self.sign(packet)
        rc, so = run(["spec", "coverage", "--spec", str(self.spec), "--evidence", packet, receipt, "--json"])
        self.assertEqual((rc, js(so)["result"]), (0, "pass"))
        rc, so = run(["spec", "coverage", "--spec", self.put("more.md", UNCOVERED_SPEC), "--evidence", packet, receipt, "--json"])
        self.assertEqual(rc, 1)                                            # negative control: an uncovered item
        self.assertEqual(len(js(so)["uncovered"]), 1)
        self.assertEqual(run(["spec", "coverage", "--spec", str(self.spec), "--evidence", str(self.dir / "none.json")])[0], 2)
        self.assertEqual(run(["spec", "coverage", "--spec", self.put("empty.md", "\n"), "--evidence", packet])[0], 2)

    def test_spine_append_verify_project_for_the_changed_path(self):
        spine = str(self.dir / "spine.jsonl")
        base = ["--repo", str(self.repo), "--file", spine]
        self.assertEqual(run(["spine", "verify", *base])[0], 2)           # unmeasurable control: no spine yet
        rc, so = run(["spine", "append", *base, "--kind", "rejected", "--text", "inline the greeting in the caller: rejected",
                      "--paths", "app/greet.txt", "--json"])
        self.assertEqual(rc, 0, so)
        rc, so = run(["spine", "append", *base, "--kind", "verified", "--text", "greeting check", "--paths", "docs/x.md",
                      "--cmd", "pytest -q", "--rc", "0", "--json"])
        self.assertEqual(rc, 0, so)
        self.assertEqual(run(["spine", "verify", *base, "--json"])[0], 0)
        rc, so = run(["spine", "project", *base, "--paths", "app/greet.txt", "--json"])
        self.assertEqual(rc, 0, so)
        self.assertEqual(js(so)["rows"][0]["path"], "app/greet.txt")
        rc, so = run(["spine", "project", *base, "--paths", "elsewhere/z.py", "--json"])
        self.assertEqual((rc, js(so)["rows"]), (0, []))                   # nothing known is rc 0 with no rows
        text = pathlib.Path(spine).read_text(encoding="utf-8")
        pathlib.Path(spine).write_text(text.replace("rejected", "verified", 1), encoding="utf-8")
        self.assertEqual(run(["spine", "verify", *base, "--json"])[0], 1)  # negative control: an edited row
        self.assertEqual(run(["spine", "project", *base, "--paths", "app/greet.txt", "--json"])[0], 1)


if __name__ == "__main__":
    unittest.main()
