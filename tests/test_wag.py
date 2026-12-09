#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""tests/test_wag.py - workload authorization grant primitives (RFC 7523 JWT, EdDSA / ES256, local JWKS).

Controls: pass (a fresh assertion verifies offline, rc 0), fail (each of the five rejections is rc 1 and names its
reason) and unmeasurable (a missing, unreadable, empty or private-key-bearing keyring is rc 2, never a pass). Known-answer
tests pin the arithmetic to RFC 8032 and RFC 6979; the shared vector file is the one the edge verifier is judged on.
"""
import ast
import contextlib
import hashlib
import io
import json
import os
import pathlib
import socket
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

import gen_wag_vectors as gen  # noqa: E402
from incierge import wag  # noqa: E402
from incierge.cli import main  # noqa: E402

FIXTURE = json.loads((ROOT / "tests" / "fixtures" / "wag_vectors.json").read_text(encoding="utf-8"))
for _v in FIXTURE["vectors"]:
    _v["token"] = ".".join(_v["token_parts"])
NOW = FIXTURE["now"]
AUD = FIXTURE["audience"]
ISS = FIXTURE["trusted_issuers"][0]


def run(argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = main(argv)
    return rc, out.getvalue(), err.getvalue()


class Workdir(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.dir = pathlib.Path(self._tmp.name)

    def write(self, name, text):
        p = self.dir / name
        p.write_text(text, encoding="utf-8")
        return str(p)


class TestKnownAnswers(unittest.TestCase):
    def test_ed25519_rfc8032_test1(self):
        seed = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
        pub, sign = wag.ed25519_public_and_sign(seed)
        self.assertEqual(pub.hex(), "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        self.assertEqual(sign(b"").hex(), "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")

    def test_p256_rfc6979_sample_sha256(self):
        d = int("C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721", 16)
        digest = hashlib.sha256(b"sample").digest()
        self.assertEqual(wag._rfc6979_k(d, digest), int("A6E3C57DD01ABE90086538398355DD4C3B17AA873382B0F24D6129493D8AAD60", 16))
        sig = wag.p256_sign(d, b"sample")
        self.assertEqual(sig.hex().upper(), "EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716"
                         "F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8")
        pub = wag.p256_public(d)
        self.assertTrue(wag.p256_verify(pub, b"sample", sig))
        self.assertFalse(wag.p256_verify(pub, b"sample!", sig))          # negative control: another message
        flipped = bytes([sig[0] ^ 1]) + sig[1:]
        self.assertFalse(wag.p256_verify(pub, b"sample", flipped))       # negative control: one bit of r
        self.assertFalse(wag.p256_verify((pub[0], (pub[1] + 1) % wag._P), b"sample", sig))  # off-curve key

    def test_thumbprint_is_rfc7638_over_sorted_members(self):
        s = gen.key("EdDSA", "ed/1")
        manual = wag.b64url(hashlib.sha256(('{"crv":"Ed25519","kty":"OKP","x":"%s"}' % s.jwk["x"]).encode()).digest())
        self.assertEqual(s.kid, manual)
        e = gen.key("ES256", "es/1")
        manual = wag.b64url(hashlib.sha256(('{"crv":"P-256","kty":"EC","x":"%s","y":"%s"}' % (e.jwk["x"], e.jwk["y"])).encode()).digest())
        self.assertEqual(e.kid, manual)


class TestSharedVectors(unittest.TestCase):
    def test_fixture_is_exactly_what_the_generator_makes(self):
        self.assertEqual(gen.main(["--check"]), 0, "tests/fixtures/wag_vectors.json drifted from tests/gen_wag_vectors.py")

    def test_every_vector_gets_its_verdict_and_reason(self):
        ring = wag.parse_jwks(json.dumps(FIXTURE["jwks"]))
        vectors = FIXTURE["vectors"]
        self.assertGreater(len(vectors), 0, "走査不能: the vector file holds 0 vectors; do not read 0 件 as pass")
        seen_good = seen_bad = 0
        for v in vectors:
            res = wag.verify_wag(v["token"], ring, audience=FIXTURE["audience"], trusted_issuers=FIXTURE["trusted_issuers"], now=NOW)
            self.assertEqual((res.ok, res.reason), (v["expect_ok"], v["expect_reason"]), v["name"])
            seen_good += 1 if res.ok else 0
            seen_bad += 0 if res.ok else 1
        self.assertGreaterEqual(seen_good, 2, "走査不能: fewer than two accepting vectors (one per algorithm)")
        self.assertGreaterEqual(seen_bad, 10)

    def test_the_five_required_negative_classes_are_present_for_both_algorithms(self):
        names = {v["name"] for v in FIXTURE["vectors"]}
        for alg in ("eddsa", "es256"):
            for cls in ("neg_bitflip_", "neg_expired_", "neg_aud_", "neg_iss_"):
                self.assertIn(cls + alg, names)
            self.assertIn("neg_kid_" + alg, names)
        self.assertIn("neg_alg_none", names)

    def test_the_accepted_claims_are_extracted(self):
        ring = wag.parse_jwks(json.dumps(FIXTURE["jwks"]))
        good = next(v for v in FIXTURE["vectors"] if v["name"] == "good_eddsa")
        res = wag.verify_wag(good["token"], ring, audience=AUD, trusted_issuers=[ISS], now=NOW)
        out = res.as_dict()
        self.assertEqual((out["iss"], out["sub"], out["aud"], out["alg"]), (ISS, "workload/build-7", AUD, "EdDSA"))
        self.assertEqual(out["kid"], gen.key("EdDSA", "ed/1").kid)


class TestCliContract(Workdir):
    def setUp(self):
        super().setUp()
        self.jwks = self.write("jwks.json", json.dumps(FIXTURE["jwks"]))
        self.by_name = {v["name"]: v for v in FIXTURE["vectors"]}

    def verify(self, token, jwks=None, now_patch=True):
        tok = self.write("t.jwt", token)
        # the clock is the real one: tokens in the fixture are far in the past/future, so verification is pinned through
        # the module default by issuing fresh tokens in the live tests below; here the fixed clock is passed in directly.
        real = wag.time.time
        wag.time.time = lambda: NOW
        try:
            return run(["wag", "verify", "--token-file", tok, "--jwks", jwks or self.jwks, "--aud", AUD, "--trusted-iss", ISS])
        finally:
            wag.time.time = real

    def test_pass_is_rc0_and_reports_iss_sub_aud_kid(self):
        rc, out, _ = self.verify(self.by_name["good_es256"]["token"])
        doc = json.loads(out)
        self.assertEqual(rc, 0)
        self.assertEqual((doc["ok"], doc["iss"], doc["sub"], doc["aud"]), (True, ISS, "workload/build-7", AUD))
        self.assertEqual(doc["kid"], gen.key("ES256", "es/1").kid)

    def test_each_negative_control_is_rc1_with_its_reason(self):
        expected = {"neg_bitflip_eddsa": "bad_signature", "neg_bitflip_es256": "bad_signature", "neg_expired_eddsa": "expired",
                    "neg_expired_es256": "expired", "neg_aud_eddsa": "aud_mismatch", "neg_aud_es256": "aud_mismatch",
                    "neg_iss_eddsa": "unknown_iss", "neg_kid_eddsa": "unknown_kid", "neg_kid_es256": "unknown_kid",
                    "neg_alg_none": "alg_none", "neg_alg_none_signed": "alg_none"}
        for name, reason in expected.items():
            rc, out, _ = self.verify(self.by_name[name]["token"])
            self.assertEqual((rc, json.loads(out)["reason"]), (1, reason), name)

    def test_missing_unreadable_empty_or_private_keyring_is_rc2_never_a_pass(self):
        good = self.by_name["good_eddsa"]["token"]
        for label, path in (("missing", str(self.dir / "absent.json")), ("directory", str(self.dir)),
                            ("garbage", self.write("g.json", "{not json")), ("no keys", self.write("e.json", '{"keys": []}')),
                            ("private member", self.write("p.json", json.dumps({"keys": [dict(FIXTURE["jwks"]["keys"][0], d="AA")]})))):
            rc, out, err = self.verify(good, jwks=path)
            self.assertEqual(rc, 2, label)
            self.assertEqual(json.loads(out)["reason"], "unmeasurable", label)
            self.assertIn("unmeasurable", err, label)

    def test_missing_token_file_and_missing_trusted_issuer_are_rc2(self):
        rc, _, _ = run(["wag", "verify", "--token-file", str(self.dir / "none.jwt"), "--jwks", self.jwks, "--aud", AUD, "--trusted-iss", ISS])
        self.assertEqual(rc, 2)
        rc, _, _ = run(["wag", "verify", "--token-file", self.write("t.jwt", "x"), "--jwks", self.jwks, "--aud", AUD])
        self.assertEqual(rc, 2)

    def test_live_roundtrip_keygen_jwks_issue_verify_with_the_network_closed(self):
        real_socket = socket.socket

        def refuse(*a, **k):
            raise AssertionError("a network socket was opened")
        socket.socket = refuse
        try:
            for alg in ("EdDSA", "ES256"):
                key = str(self.dir / ("k-" + alg))
                rc, out, _ = run(["wag", "keygen", "--alg", alg, "--key-file", key])
                self.assertEqual(rc, 0)
                if os.name != "nt":  # Windows has no POSIX mode bits: os.open(..., 0o600) reads back as 0o666 there
                    self.assertEqual(oct(os.stat(key).st_mode & 0o777), "0o600")
                rc2, _, _ = run(["wag", "keygen", "--alg", alg, "--key-file", key])
                self.assertEqual(rc2, 2, "keygen must not overwrite an existing key file")
                rc, jwks_text, _ = run(["wag", "jwks", "--alg", alg, "--key-file", key])
                self.assertEqual(rc, 0)
                self.assertNotIn('"d"', jwks_text)
                jwks = self.write("j-%s.json" % alg, jwks_text)
                rc, token, _ = run(["wag", "issue", "--alg", alg, "--key-file", key, "--iss", "https://i.test.invalid", "--sub", "w1",
                                    "--aud", "https://a.test.invalid", "--ttl", "120"])
                self.assertEqual(rc, 0)
                tf = self.write("tok-%s" % alg, token)
                rc, out, _ = run(["wag", "verify", "--token-file", tf, "--jwks", jwks, "--aud", "https://a.test.invalid",
                                  "--trusted-iss", "https://i.test.invalid"])
                self.assertEqual((rc, json.loads(out)["sub"]), (0, "w1"))
                rc, out, _ = run(["wag", "verify", "--token-file", tf, "--jwks", jwks, "--aud", "https://other.test.invalid",
                                  "--trusted-iss", "https://i.test.invalid"])
                self.assertEqual((rc, json.loads(out)["reason"]), (1, "aud_mismatch"))
        finally:
            socket.socket = real_socket

    def test_form_output_is_the_rfc7523_request_body(self):
        key = str(self.dir / "k")
        run(["wag", "keygen", "--key-file", key])
        rc, out, _ = run(["wag", "issue", "--key-file", key, "--iss", "i", "--sub", "s", "--aud", "a", "--form"])
        self.assertEqual(rc, 0)
        self.assertTrue(out.startswith("grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&assertion=ey"))

    def test_schema_describes_wag_with_the_exit_contract(self):
        rc, out, _ = run(["--schema", "wag"])
        self.assertEqual(rc, 0)
        doc = json.loads(out)["x-subcommand"]
        self.assertEqual(set(doc["exit_codes"]), {"0", "1", "2"})
        self.assertIn("--trusted-iss", doc["input"]["$ref"] and json.loads(out)["$defs"]["wag_input"]["properties"])


class TestJwksExport(unittest.TestCase):
    def test_export_is_deterministic_public_only_and_kid_is_the_thumbprint(self):
        a, b = gen.key("EdDSA", "ed/1"), gen.key("ES256", "es/1")
        text = wag.export_jwks([a, b])
        self.assertEqual(text, wag.export_jwks([b, a]), "order of the input must not change the bytes")
        doc = json.loads(text)
        self.assertGreater(len(doc["keys"]), 0)
        for k in doc["keys"]:
            self.assertEqual(k["kid"], wag.jwk_thumbprint(k))
            self.assertTrue(set(k) <= {"kty", "crv", "x", "y", "kid", "alg", "use"}, "a private member leaked: %s" % sorted(k))
        self.assertEqual(json.loads(text), FIXTURE["jwks"])


class TestBounds(unittest.TestCase):
    def test_issue_refuses_a_ttl_above_the_bound_and_bad_claims(self):
        s = gen.key("EdDSA", "ed/1")
        for kw in ({"ttl": 3601}, {"ttl": 0}, {"ttl": True}, {"sub": ""}, {"aud": []}):
            args = dict(iss="i", sub="s", aud="a", ttl=60)
            args.update(kw)
            with self.assertRaises(ValueError):
                wag.issue_wag(s, **args)

    def test_provenance_holds_iss_sub_kid_and_no_token_or_secret_and_refuses_unverified(self):
        ring = wag.parse_jwks(json.dumps(FIXTURE["jwks"]))
        good = next(v for v in FIXTURE["vectors"] if v["name"] == "good_es256")
        res = wag.verify_wag(good["token"], ring, audience=AUD, trusted_issuers=[ISS], now=NOW)
        rec = wag.provenance_record(res, verified_at=NOW)
        self.assertEqual((rec["iss"], rec["sub"], rec["kid"]), (ISS, "workload/build-7", gen.key("ES256", "es/1").kid))
        self.assertNotIn(good["token"].split(".")[2], json.dumps(rec))
        bad = wag.verify_wag("x.y.z", ring, audience=AUD, trusted_issuers=[ISS], now=NOW)
        with self.assertRaises(ValueError):
            wag.provenance_record(bad)

    def test_module_imports_no_network_and_no_third_party_module(self):
        tree = ast.parse((SRC / "incierge" / "wag.py").read_text(encoding="utf-8"))
        names = {a.name.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
        names |= {n.module.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and n.level == 0 and n.module}
        self.assertGreater(len(names), 5, "走査不能: too few imports seen to be a measurement; do not read 0 件 as clean")
        self.assertFalse(names & {"socket", "http", "urllib3", "requests", "ssl", "ftplib", "smtplib"}, names)
        self.assertNotIn("urllib.request", {n.module for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)})


if __name__ == "__main__":
    unittest.main()
