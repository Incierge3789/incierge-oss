#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""tests/test_blind_check.py - Blind Diff Check: pack a blind packet, sign a hybrid receipt, verify it offline.

Every verdict path has a positive (rc 0), a negative (rc 1, asserted ``== 1``) and an unmeasurable (rc 2) control that
runs through the same helpers. One-bit tampers: the diff, a packet field, the Ed25519 half, the ML-DSA half and the
WAG iss / sub. The known-answer receipts come from tests/gen_blind_vectors.py (deterministic, no private material)."""
import base64
import contextlib
import hashlib
import importlib.util
import io
import itertools
import json
import os
import pathlib
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
SRC = ROOT / "src"
for p in (str(SRC), str(HERE)):
    if p not in sys.path:
        sys.path.insert(0, p)


def _load(name):
    spec = importlib.util.spec_from_file_location(name, str(HERE / (name + ".py")))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


g = _load("_gitrepo")
ms = _load("_minischema")
import gen_blind_vectors as gen  # noqa: E402
from incierge import blind_check as bc  # noqa: E402
from incierge import crypto_agility as ca  # noqa: E402
from incierge import mldsa, mldsa_sign  # noqa: E402
from incierge import prescription as rx  # noqa: E402
from incierge import wag  # noqa: E402
from incierge.cli import main  # noqa: E402
from incierge.guard.mcp_server import handle_guard_jsonrpc  # noqa: E402

try:
    from cryptography.hazmat.primitives.asymmetric import mldsa as _cm
except ImportError:
    _cm = None

FIXTURE = json.loads((HERE / "fixtures" / "blind_check_vectors.json").read_text(encoding="utf-8"))
PRESCRIPTION = json.loads((SRC / "incierge" / "schemas" / "prescription.schema.json").read_text(encoding="utf-8"))
ISS = gen.ISS
GOOD_ITEMS = [{"id": "A1", "kind": "behavior", "text": "f.txt gains a line"}, {"id": "A2", "kind": "regression", "text": "a stays"}]
GOOD_PROBES = [{"id": "A1", "rc": 0}, {"id": "A2", "rc": 0}]


_COUNTER = itertools.count()


def run(argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = main(argv)
    return rc, out.getvalue(), err.getvalue()


def flip_hex(text, byte_index):
    raw = bytearray(bytes.fromhex(text))
    raw[byte_index] ^= 0x01
    return bytes(raw).hex()


class Env(unittest.TestCase):
    """A scratch directory with a repository holding a base and a head commit, keys and a WAG keyring."""

    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory()
        cls.dir = pathlib.Path(cls._tmp.name)
        cls.repo = g.make_repo({"f.txt": "a\n"})
        cls.base = g.git(cls.repo, "rev-parse", "HEAD")
        cls.head = g.commit_file(cls.repo, "f.txt", "a\nb\n", msg="SECRET-RATIONALE implemented the thing")
        priv, pub = gen.hybrid("signer/1")
        cls.priv_path, cls.pub_path = cls.dir / "k.json", cls.dir / "k.pub"
        cls.priv_path.write_text(json.dumps(priv), encoding="utf-8")
        cls.pub_path.write_text(json.dumps(pub), encoding="utf-8")
        _, other_pub = gen.hybrid("signer/other")
        cls.other_pub = cls.dir / "other.pub"
        cls.other_pub.write_text(json.dumps(other_pub), encoding="utf-8")
        cls.signer = gen.wag_signer()
        cls.wag_key = cls.dir / "wag.key"
        cls.wag_key.write_text(gen.seed("wag/1").hex() + "\n", encoding="ascii")
        cls.jwks = cls.dir / "jwks.json"
        cls.jwks.write_text(wag.export_jwks([cls.signer]), encoding="utf-8")
        cls.other_jwks = cls.dir / "other_jwks.json"
        cls.other_jwks.write_text(wag.export_jwks([gen.wag_signer("wag/other")]), encoding="utf-8")

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()

    def path(self, name):
        return str(self.dir / ("%d-%s" % (next(_COUNTER), name)))

    def write(self, name, obj, raw=None):
        p = self.path(name)
        with open(p, "wb") as fh:
            fh.write(raw if raw is not None else (obj if isinstance(obj, bytes) else json.dumps(obj).encode("utf-8")))
        return p

    def pack(self, items=GOOD_ITEMS, probes=GOOD_PROBES, base=None, head=None, extra=()):
        out = self.path("packet.json")
        rc, so, se = run(["blind-check", "pack", "--repo", str(self.repo), "--base", base or self.base, "--head", head or self.head,
                          "--items", self.write("items.json", items), "--probe-results", self.write("probes.json", probes),
                          "--out", out, "--json", *extra])
        return rc, (json.loads(so) if so.strip() else {}), out

    def sign(self, packet, extra=None):
        out = self.path("receipt.json")
        argv = ["blind-check", "sign", "--packet", packet, "--hybrid-key", str(self.priv_path), "--out", out, "--json"]
        argv += extra if extra is not None else ["--wag-key", str(self.wag_key), "--iss", ISS, "--sub", gen.SUB]
        rc, so, se = run(argv)
        return rc, (json.loads(so) if so.strip() else {}), out

    def verify(self, receipt, packet, pub=None, jwks=True, iss=(ISS,), prescription=False):
        argv = ["blind-check", "verify", "--receipt", receipt, "--packet", packet, "--hybrid-pub", str(pub or self.pub_path)]
        if jwks:
            argv += ["--jwks", str(jwks if isinstance(jwks, (str, pathlib.Path)) else self.jwks)]
            for i in iss:
                argv += ["--trusted-iss", i]
        argv.append("--prescription" if prescription else "--json")
        rc, so, se = run(argv)
        return rc, (json.loads(so) if so.strip() else {})

    def good_pair(self):
        rc, doc, packet = self.pack()
        self.assertEqual(rc, 0, doc)
        rc, doc, receipt = self.sign(packet)
        self.assertEqual(rc, 0, doc)
        return receipt, packet

    def read_receipt(self, receipt):
        return json.loads(pathlib.Path(receipt).read_text(encoding="utf-8"))

    def resign(self, receipt_doc, body_changes=None):
        """A receipt re-signed by the real key holder after the body changed (what a lying signer could produce)."""
        priv = json.loads(self.priv_path.read_text(encoding="utf-8"))
        body = dict(receipt_doc, **(body_changes or {}))
        body.pop("signature", None)
        pq_pub, secret = mldsa_sign.keygen("ml-dsa-65", bytes.fromhex(priv["pq_seed"]))
        ed_pub, ed_sign = wag.ed25519_public_and_sign(bytes.fromhex(priv["ed_seed"]))
        signed = ca.hybrid_message(priv["alg"], bc.canonical(body))
        sig = ca.join_composite(priv["alg"], {"ml-dsa-65": mldsa_sign.sign(secret, signed, priv["alg"].encode(), b"\x00" * 32), "ed25519": ed_sign(signed)})
        return self.write("forged.json", None, bc.canonical(dict(body, signature=sig.hex())) + b"\n")


class TestPack(Env):
    def test_pass_packet_has_only_the_allowed_content(self):
        rc, doc, out = self.pack(items=[dict(i, rationale="because I thought so") for i in GOOD_ITEMS],
                                 probes=[dict(p, stdout="log line") for p in GOOD_PROBES])
        self.assertEqual(rc, 0, doc)
        self.assertEqual(doc["verdict"], "pass")
        self.assertEqual(doc["dropped_keys"], ["items.rationale", "probes.stdout"])
        raw = pathlib.Path(out).read_bytes()
        packet = json.loads(raw)
        self.assertEqual(sorted(packet), ["diff_b64", "diff_sha256", "items", "probes", "schema"])
        self.assertNotIn(b"SECRET-RATIONALE", raw)          # the commit message never enters the packet
        self.assertNotIn(b"because I thought so", raw)
        self.assertNotIn(b"log line", raw)
        self.assertEqual(hashlib.sha256(raw).hexdigest(), doc["packet_digest"])
        self.assertEqual(raw, bc.canonical(packet) + b"\n")  # canonical: sorted keys, no whitespace

    def test_diff_is_git_diff_bytes_and_pack_is_deterministic(self):
        rc, doc, out = self.pack()
        packet = json.loads(pathlib.Path(out).read_bytes())
        diff = base64.b64decode(packet["diff_b64"])
        self.assertEqual(hashlib.sha256(diff).hexdigest(), packet["diff_sha256"])
        self.assertIn(b"+b\n", diff)
        self.assertTrue(diff.startswith(b"diff --git a/f.txt b/f.txt"))
        self.assertNotIn(b"SECRET-RATIONALE", diff)
        rc2, doc2, out2 = self.pack()
        self.assertEqual(doc["packet_digest"], doc2["packet_digest"])
        self.assertEqual(pathlib.Path(out).read_bytes(), pathlib.Path(out2).read_bytes())

    def test_fail_paths_are_rc_1(self):
        rc, doc, _ = self.pack(probes=[{"id": "A1", "rc": 0}, {"id": "A2", "rc": 1}])
        self.assertEqual(rc, 1)
        self.assertEqual((doc["verdict"], doc["reason"]), ("fail", "probe_failed"))
        rc, doc, _ = self.pack(probes=[{"id": "A1", "rc": 0}])      # A2 has no probe
        self.assertEqual(rc, 1)
        self.assertEqual((doc["verdict"], doc["reason"], doc["uncovered"]), ("fail", "uncovered_item", ["A2"]))
        rc, doc, _ = self.pack(probes=GOOD_PROBES + [{"command": "pytest -q", "rc": 1}])   # a failing command-only probe
        self.assertEqual(rc, 1)
        rc, doc, _ = self.pack(probes=[{"id": "A1", "rc": 0}, {"id": "ghost", "rc": 0}])   # an unknown id covers nothing
        self.assertEqual((rc, doc["uncovered"]), (1, ["A2"]))
        rc, doc, _ = self.pack(probes=[{"id": "A1", "rc": 0}, {"command": "echo ok", "rc": 0}])  # a command covers no item
        self.assertEqual((rc, doc["uncovered"]), (1, ["A2"]))

    def test_unmeasurable_paths_are_rc_2(self):
        rc, doc, out = self.pack(base=self.head)                              # empty diff
        self.assertEqual((rc, doc["reason"]), (2, "empty_diff"))
        rc, doc, _ = self.pack(items=[])                                       # 0 items
        self.assertEqual((rc, doc["reason"]), (2, "no_items"))
        rc, doc, _ = self.pack(probes=GOOD_PROBES + [{"id": "A1", "rc": 2}])
        self.assertEqual((rc, doc["reason"]), (2, "probe_unmeasurable"))
        for bad_probes in ([{"id": "A1", "rc": 3}], [{"id": "A1", "rc": True}], [{"rc": 0}], "nope", [{"id": "A1"}]):
            rc, doc, out = self.pack(probes=bad_probes)
            self.assertEqual(rc, 2, bad_probes)
            self.assertFalse(os.path.exists(out), "no packet for a malformed input")
        for bad_items in ([{"id": "A1"}], [{"text": "x"}], [{"id": "A1", "text": "x"}, {"id": "A1", "text": "y"}], {"nope": 1}):
            self.assertEqual(self.pack(items=bad_items)[0], 2, bad_items)
        self.assertEqual(self.pack(base="no-such-rev")[0], 2)
        with self.assertRaises(bc.BlindUnmeasurable):                          # an option-shaped revision is refused
            bc.git_diff_bytes(str(self.repo), "--output=/x", self.head)

    def test_unreadable_and_empty_inputs_are_rc_2(self):
        out = self.path("p.json")
        argv = ["blind-check", "pack", "--repo", str(self.repo), "--base", self.base, "--head", self.head, "--out", out, "--json"]
        ok_items, ok_probes = self.write("i.json", GOOD_ITEMS), self.write("p.json", GOOD_PROBES)
        self.assertEqual(run(argv + ["--items", self.path("missing"), "--probe-results", ok_probes])[0], 2)
        self.assertEqual(run(argv + ["--items", self.write("e.json", None, b""), "--probe-results", ok_probes])[0], 2)
        self.assertEqual(run(argv + ["--items", ok_items, "--probe-results", self.write("n.json", None, b"not json")])[0], 2)
        self.assertEqual(run(argv + ["--items", ok_items])[0], 2)           # a missing argument
        self.assertEqual(run(argv + ["--items", ok_items, "--probe-results", ok_probes])[0], 0)   # control: the same argv passes
        self.assertEqual(run(argv + ["--items", ok_items, "--probe-results", ok_probes])[0], 2)   # never overwrites the packet

    def test_verdict_function_table(self):
        def verdict(diff, items, probes):
            return bc.compute_verdict(bc.build_packet(diff, *[bc.clean_items(items)[0], bc.clean_probes(probes)[0]]))[0]
        d = b"x"
        self.assertEqual(verdict(d, GOOD_ITEMS, GOOD_PROBES), "pass")
        self.assertEqual(verdict(d, GOOD_ITEMS, GOOD_PROBES + [{"command": "c", "rc": 1}]), "fail")
        self.assertEqual(verdict(d, GOOD_ITEMS, GOOD_PROBES[:1]), "fail")
        self.assertEqual(verdict(d, GOOD_ITEMS, GOOD_PROBES + [{"command": "c", "rc": 2}]), "unmeasurable")
        self.assertEqual(verdict(b"", GOOD_ITEMS, GOOD_PROBES), "unmeasurable")
        self.assertEqual(verdict(d, [], []), "unmeasurable")
        self.assertEqual(verdict(d, GOOD_ITEMS, [{"id": "A1", "rc": 1}, {"id": "A2", "rc": 2}]), "fail")   # a measured failure stays a fail


class TestSignVerify(Env):
    def test_round_trip_passes_and_keeps_no_secret(self):
        receipt, packet = self.good_pair()
        rc, doc = self.verify(receipt, packet)
        self.assertEqual(rc, 0, doc)
        self.assertEqual((doc["result"], doc["reason"], doc["verdict"]), ("pass", "ok", "pass"))
        self.assertEqual(doc["components"], {"ml-dsa-65": True, "ed25519": True})
        self.assertEqual(doc["provenance"], {"iss": ISS, "sub": gen.SUB, "kid": self.signer.kid, "checked": True})
        self.assertTrue(all(doc["checks"].values()), doc["checks"])
        text = pathlib.Path(receipt).read_text(encoding="utf-8")
        data = json.loads(text)
        self.assertEqual(sorted(data), ["alg", "key_id", "packet_digest", "provenance", "schema", "signature", "verdict"])
        self.assertEqual(sorted(data["provenance"]), ["iss", "kid", "sub"])
        priv = json.loads(self.priv_path.read_text(encoding="utf-8"))
        for secret in (priv["pq_seed"], priv["ed_seed"], gen.seed("wag/1").hex(), "eyJ"):   # seeds and a JWT header
            self.assertNotIn(secret, text)

    def test_keygen_writes_a_private_key_with_a_closed_mode(self):
        k, pub = self.path("kg.key"), self.path("kg.pub")
        rc, so, _ = run(["blind-check", "keygen", "--hybrid-key", k, "--hybrid-pub", pub, "--json"])
        self.assertEqual(rc, 0, so)
        if os.name == "posix":                                                 # Windows reads 0o600 back as 0o666
            self.assertEqual(os.stat(k).st_mode & 0o777, 0o600)
        self.assertEqual(run(["blind-check", "keygen", "--hybrid-key", k, "--hybrid-pub", pub, "--json"])[0], 2)   # never overwrites
        alg, key = bc.load_public(pub)
        self.assertEqual((alg, len(key)), ("ml-dsa-65+ed25519", 1984))
        self.assertEqual(bc.generate_keypair(alg, b"\x01" * 32, b"\x02" * 32), bc.generate_keypair(alg, b"\x01" * 32, b"\x02" * 32))

    def test_sign_with_a_token_file_and_a_jwks(self):
        _, _, packet = self.pack()
        token = wag.issue_wag(self.signer, iss=ISS, sub=gen.SUB, aud=bc.AUDIENCE, ttl=300)
        tok = self.write("t.txt", None, token.encode("ascii"))
        route = ["--wag-token", tok, "--jwks", str(self.jwks), "--trusted-iss", ISS]
        rc, doc, receipt = self.sign(packet, route)
        self.assertEqual(rc, 0, doc)
        self.assertNotIn(token, pathlib.Path(receipt).read_text(encoding="utf-8"))
        self.assertEqual(self.verify(receipt, packet)[0], 0)
        # negative controls: an untrusted issuer, another keyring and another audience each refuse to sign (rc 1, no receipt)
        for route_bad in (["--wag-token", tok, "--jwks", str(self.jwks), "--trusted-iss", "https://elsewhere.test.invalid"],
                          ["--wag-token", tok, "--jwks", str(self.other_jwks), "--trusted-iss", ISS],
                          ["--wag-token", tok, "--jwks", str(self.jwks), "--trusted-iss", ISS, "--aud", "elsewhere"]):
            rc, doc, receipt = self.sign(packet, route_bad)
            self.assertEqual(rc, 1, route_bad)
            self.assertEqual(doc["reason"], "wag_rejected")
            self.assertFalse(os.path.exists(receipt))
        # unmeasurable: no assertion route at all, an unreadable token file, an unreadable keyring
        self.assertEqual(self.sign(packet, [])[0], 2)
        self.assertEqual(self.sign(packet, ["--wag-token", self.path("none"), "--jwks", str(self.jwks), "--trusted-iss", ISS])[0], 2)
        self.assertEqual(self.sign(packet, ["--wag-token", tok, "--jwks", self.path("none"), "--trusted-iss", ISS])[0], 2)
        self.assertEqual(self.sign(packet, ["--wag-token", tok, "--jwks", str(self.jwks)])[0], 2)

    def test_a_fail_packet_gets_a_fail_receipt_and_verify_is_rc_1(self):
        rc, doc, packet = self.pack(probes=[{"id": "A1", "rc": 0}])
        self.assertEqual(rc, 1)
        rc, doc, receipt = self.sign(packet)
        self.assertEqual((rc, doc["verdict"]), (1, "fail"))
        rc, out = self.verify(receipt, packet)
        self.assertEqual(rc, 1)
        self.assertEqual(out["reason"], "verdict_fail")
        self.assertTrue(out["checks"]["signature"])                            # the receipt itself is genuine: the verdict is the failure

    def test_an_unmeasurable_receipt_is_rc_2_not_a_pass(self):
        rc, doc, packet = self.pack(base=self.head)
        self.assertEqual(rc, 2)
        rc, doc, receipt = self.sign(packet)
        self.assertEqual((rc, doc["verdict"]), (2, "unmeasurable"))
        rc, out = self.verify(receipt, packet)
        self.assertEqual((rc, out["reason"]), (2, "verdict_unmeasurable"))

    def test_sign_refuses_a_malformed_or_missing_packet(self):
        for packet in (self.path("none"), self.write("e", None, b""), self.write("j", None, b"{not json"), self.write("s", {"schema": "x"})):
            rc, doc, receipt = self.sign(packet)
            self.assertEqual(rc, 2, packet)
            self.assertFalse(os.path.exists(receipt))

    # ---- one-bit tampers: every one is rc 1 and names what broke
    def test_tamper_diff_bit(self):
        receipt, packet = self.good_pair()
        doc = json.loads(pathlib.Path(packet).read_bytes())
        diff = bytearray(base64.b64decode(doc["diff_b64"]))
        diff[-3] ^= 0x01
        # (1) the diff changes, the packet is not re-hashed: the digest differs
        raw1 = bc.canonical(dict(doc, diff_b64=base64.b64encode(bytes(diff)).decode("ascii"))) + b"\n"
        rc, out = self.verify(receipt, self.write("t1.json", None, raw1))
        self.assertEqual((rc, out["reason"]), (1, "packet_digest_mismatch"))
        # (2) the attacker also fixes diff_sha256: the packet digest still differs
        raw2 = bc.canonical(dict(doc, diff_b64=base64.b64encode(bytes(diff)).decode("ascii"), diff_sha256=hashlib.sha256(bytes(diff)).hexdigest())) + b"\n"
        rc, out = self.verify(receipt, self.write("t2.json", None, raw2))
        self.assertEqual((rc, out["reason"]), (1, "packet_digest_mismatch"))
        self.assertEqual(self.verify(receipt, packet)[0], 0)                   # control: the genuine packet passes

    def test_tamper_packet_field_bit(self):
        receipt, packet = self.good_pair()
        doc = json.loads(pathlib.Path(packet).read_bytes())
        doc["items"][0]["text"] = doc["items"][0]["text"][:-1] + chr(ord(doc["items"][0]["text"][-1]) ^ 1)
        rc, out = self.verify(receipt, self.write("t.json", None, bc.canonical(doc) + b"\n"))
        self.assertEqual((rc, out["reason"]), (1, "packet_digest_mismatch"))
        doc = json.loads(pathlib.Path(packet).read_bytes())
        doc["probes"][0]["rc"] = 1                                             # a probe result changed
        rc, out = self.verify(receipt, self.write("t3.json", None, bc.canonical(doc) + b"\n"))
        self.assertEqual((rc, out["reason"]), (1, "packet_digest_mismatch"))
        rc, out = self.verify(receipt, self.write("t4.json", None, b"{broken"))     # a packet cut into non-JSON is also not a pass
        self.assertEqual((rc, out["reason"]), (1, "packet_digest_mismatch"))

    def test_tamper_ed25519_half_bit(self):
        receipt, packet = self.good_pair()
        doc = self.read_receipt(receipt)
        doc["signature"] = flip_hex(doc["signature"], len(doc["signature"]) // 2 - 1)    # last byte: inside the Ed25519 part
        rc, out = self.verify(self.write("r.json", doc), packet)
        self.assertEqual((rc, out["reason"]), (1, "bad_signature"))
        self.assertEqual(out["components"], {"ml-dsa-65": True, "ed25519": False})

    def test_tamper_mldsa_half_bit(self):
        receipt, packet = self.good_pair()
        doc = self.read_receipt(receipt)
        doc["signature"] = flip_hex(doc["signature"], 0)                       # first byte: inside the ML-DSA part
        rc, out = self.verify(self.write("r.json", doc), packet)
        self.assertEqual((rc, out["reason"]), (1, "bad_signature"))
        self.assertEqual(out["components"], {"ml-dsa-65": False, "ed25519": True})

    def test_tamper_wag_iss_and_sub_bit(self):
        receipt, packet = self.good_pair()
        for field in ("iss", "sub", "kid"):
            doc = self.read_receipt(receipt)
            v = doc["provenance"][field]
            doc["provenance"][field] = v[:-1] + chr(ord(v[-1]) ^ 1)
            rc, out = self.verify(self.write("r.json", doc), packet, jwks=False)
            self.assertEqual((rc, out["reason"]), (1, "bad_signature"), field)
        self.assertEqual(self.verify(receipt, packet, jwks=False)[0], 0)       # control

    def test_tamper_verdict_and_digest_fields(self):
        _, _, fail_packet = self.pack(probes=[{"id": "A1", "rc": 0}])
        _, _, fail_receipt = self.sign(fail_packet)
        doc = self.read_receipt(fail_receipt)
        doc["verdict"] = "pass"                                                # an unsigned edit of the verdict
        rc, out = self.verify(self.write("r.json", doc), fail_packet)
        self.assertEqual((rc, out["reason"]), (1, "bad_signature"))
        # a key holder who signs a pass over a failing packet is caught by the recomputed verdict
        forged = self.resign(self.read_receipt(fail_receipt), {"verdict": "pass"})
        rc, out = self.verify(forged, fail_packet)
        self.assertEqual((rc, out["reason"]), (1, "verdict_mismatch"))
        self.assertTrue(out["checks"]["signature"])
        receipt, packet = self.good_pair()
        doc = self.read_receipt(receipt)
        doc["packet_digest"] = flip_hex(doc["packet_digest"], 0)
        rc, out = self.verify(self.write("r2.json", doc), packet)
        self.assertEqual((rc, out["reason"]), (1, "packet_digest_mismatch"))

    def test_wrong_key_and_provenance_controls(self):
        receipt, packet = self.good_pair()
        rc, out = self.verify(receipt, packet, pub=self.other_pub)
        self.assertEqual(rc, 1)
        self.assertIn(out["reason"], ("bad_signature", "key_mismatch"))
        self.assertEqual(out["components"], {"ml-dsa-65": False, "ed25519": False})
        rc, out = self.verify(receipt, packet, iss=("https://elsewhere.test.invalid",))
        self.assertEqual((rc, out["reason"]), (1, "provenance_untrusted"))
        rc, out = self.verify(receipt, packet, jwks=self.other_jwks)           # the kid is not in this keyring
        self.assertEqual((rc, out["reason"]), (1, "provenance_untrusted"))
        rc, out = self.verify(receipt, packet, jwks=False)                     # no keyring: reported as unchecked, not as checked
        self.assertEqual((rc, out["provenance"]["checked"]), (0, False))

    def test_malformed_receipt_is_rc_1_and_unreadable_is_rc_2(self):
        receipt, packet = self.good_pair()
        doc = self.read_receipt(receipt)
        for broken in ({k: v for k, v in doc.items() if k != "signature"}, dict(doc, extra=1), dict(doc, verdict="maybe"),
                       dict(doc, alg="ed25519"), dict(doc, signature="zz")):
            rc, out = self.verify(self.write("m.json", broken), packet)
            self.assertEqual((rc, out["reason"]), (1, "receipt_malformed"), broken)
        self.assertEqual(self.verify(self.write("ok.json", doc), packet)[0], 0)    # control: the unbroken copy passes
        for bad in (self.path("none"), self.write("e.json", None, b""), self.write("n.json", None, b"not json"), self.write("a.json", [1])):
            self.assertEqual(self.verify(bad, packet)[0], 2, bad)
        self.assertEqual(self.verify(receipt, self.path("none"))[0], 2)
        self.assertEqual(self.verify(receipt, self.write("e2.json", None, b""))[0], 2)
        self.assertEqual(self.verify(receipt, packet, pub=self.path("none"))[0], 2)
        self.assertEqual(self.verify(receipt, packet, pub=self.write("p.json", {"schema": "x"}))[0], 2)
        self.assertEqual(self.verify(receipt, packet, jwks=self.path("none"))[0], 2)
        self.assertEqual(self.verify(receipt, packet, iss=())[0], 2)              # a keyring without a trusted issuer

    def test_known_answer_vectors(self):
        pub = self.write("pub.json", FIXTURE["public_key"])
        jwks = self.write("jwks.json", FIXTURE["jwks"])
        for name in ("pass", "fail"):
            v = FIXTURE[name]
            rc, out = self.verify(self.write(name + "-r.json", None, v["receipt"].encode()), self.write(name + "-p.json", None, v["packet"].encode()),
                                  pub=pub, jwks=jwks)
            self.assertEqual(rc, v["expect_rc"], (name, out))
        self.assertEqual(run(["blind-check", "verify", "--receipt", self.write("kr", None, FIXTURE["pass"]["receipt"].encode()),
                              "--packet", self.write("kp", None, FIXTURE["pass"]["packet"].encode()), "--hybrid-pub", pub])[0], 0)
        self.assertEqual(fixture_is_current(), 0, "the fixture is the generator's output")


def fixture_is_current():
    return 0 if gen.OUT.read_text(encoding="utf-8") == json.dumps(gen.build(), indent=2, sort_keys=True) + "\n" else 1


class TestPrescriptionAndTool(Env):
    def check_prescription(self, doc):
        self.assertEqual(ms.errors(doc, PRESCRIPTION), [])
        self.assertLessEqual(rx.estimate_tokens(doc), rx.MAX_TOKENS)
        self.assertEqual(sorted(doc), ["changed_paths", "failed_check", "minimal_repro", "next_step", "rc", "result"])

    def test_cli_prescription_on_each_verdict(self):
        receipt, packet = self.good_pair()
        rc, doc = self.verify(receipt, packet, prescription=True)
        self.assertEqual((rc, doc["result"]), (0, "pass"))
        self.check_prescription(doc)
        bad = self.read_receipt(receipt)
        bad["signature"] = flip_hex(bad["signature"], 0)
        rc, doc = self.verify(self.write("b.json", bad), packet, prescription=True)
        self.assertEqual((rc, doc["result"], doc["rc"], doc["failed_check"]), (1, "fail", 1, "blind_check.verify"))
        self.assertIn("bad_signature", doc["next_step"])
        self.check_prescription(doc)
        rc, doc = self.verify(self.path("none"), packet, prescription=True)
        self.assertEqual((rc, doc["result"], doc["rc"], doc["failed_check"]), (2, "unmeasurable", 2, "blind_check.verify"))
        self.check_prescription(doc)

    def test_prescription_stays_small_on_adversarial_input(self):
        huge = "x" * 5000
        out = self.path("o.json")
        rc, so, _ = run(["blind-check", "pack", "--repo", huge, "--base", huge, "--head", huge, "--items", huge, "--probe-results", huge,
                         "--out", huge, "--prescription"])
        self.assertEqual(rc, 2)
        self.check_prescription(json.loads(so))
        rc, so, _ = run(["blind-check", "verify", "--receipt", huge, "--packet", huge, "--hybrid-pub", huge, "--prescription"])
        self.assertEqual(rc, 2)
        self.check_prescription(json.loads(so))
        # a huge acceptance item and a huge probe command still give a small result
        rc, doc, _ = self.pack(items=[{"id": "A1", "text": "t" * 3900}], probes=[{"id": "A1", "rc": 0, "command": "c" * 3900}], extra=["--prescription"])
        self.assertEqual(rc, 0)
        doc = rx.from_blind_check({"action": "verify", "result": "fail", "rc": 1, "reason": "r" * 9000},
                                  type("A", (), {"receipt": huge, "packet": huge, "hybrid_pub": huge})())
        self.check_prescription(doc)

    def rpc(self, name, args, req_id=1):
        resp = handle_guard_jsonrpc(self.repo, {"jsonrpc": "2.0", "id": req_id, "method": "tools/call", "params": {"name": name, "arguments": args}})
        return resp["result"]["isError"], json.loads(resp["result"]["content"][0]["text"])

    def test_guard_tool_listed_once(self):
        tools = handle_guard_jsonrpc(self.repo, {"jsonrpc": "2.0", "id": 1, "method": "tools/list"})["result"]["tools"]
        self.assertEqual([t["name"] for t in tools].count("incierge_blind_check_verify"), 1)

    def test_guard_tool_pass_fail_unmeasurable(self):
        receipt, packet = self.good_pair()
        args = {"receipt": receipt, "packet": packet, "hybrid_pub": str(self.pub_path), "jwks": str(self.jwks), "trusted_iss": [ISS]}
        is_error, body = self.rpc("incierge_blind_check_verify", args)
        self.assertIs(is_error, False)
        self.assertEqual((body["result"], body["rc"]), ("pass", 0))
        bad = self.read_receipt(receipt)
        bad["signature"] = flip_hex(bad["signature"], 0)
        is_error, body = self.rpc("incierge_blind_check_verify", dict(args, receipt=self.write("b.json", bad)))
        self.assertIs(is_error, True)
        self.assertEqual((body["result"], body["rc"]), ("fail", 1))
        self.assertEqual(body["prescription"]["failed_check"], "blind_check.verify")
        self.check_prescription(body["prescription"])
        is_error, body = self.rpc("incierge_blind_check_verify", dict(args, packet=self.path("none")))
        self.assertIs(is_error, True)
        self.assertEqual((body["result"], body["rc"]), ("unmeasurable", 2))
        self.check_prescription(body["prescription"])
        is_error, body = self.rpc("incierge_blind_check_verify", {})
        self.assertEqual((is_error, body["rc"]), (True, 2))


class TestMldsaSigner(unittest.TestCase):
    def test_signature_verifies_with_the_independent_verifier(self):
        for name in ("ml-dsa-44", "ml-dsa-65", "ml-dsa-87"):
            pub, secret = mldsa_sign.keygen(name, hashlib.sha256(name.encode()).digest())
            self.assertEqual(len(pub), mldsa.PARAMS[name].pk_len)
            sig = mldsa_sign.sign(secret, b"message", b"ctx", b"\x00" * 32)
            self.assertEqual(len(sig), mldsa.PARAMS[name].sig_len)
            self.assertTrue(mldsa.verify(name, pub, b"message", sig, b"ctx"))
            self.assertFalse(mldsa.verify(name, pub, b"messagf", sig, b"ctx"))   # another message
            self.assertFalse(mldsa.verify(name, pub, b"message", sig, b"ctx2"))  # another context
            self.assertEqual(sig, mldsa_sign.sign(secret, b"message", b"ctx", b"\x00" * 32))   # deterministic for fixed rnd
            self.assertNotEqual(sig, mldsa_sign.sign(secret, b"message", b"ctx", b"\x01" * 32))

    @unittest.skipIf(_cm is None, "cryptography ML-DSA oracle not installed")
    def test_public_key_and_signature_match_the_oracle(self):
        seed = hashlib.sha256(b"oracle").digest()
        pub, secret = mldsa_sign.keygen("ml-dsa-65", seed)
        oracle = _cm.MLDSA65PrivateKey.from_seed_bytes(seed)
        self.assertEqual(pub, oracle.public_key().public_bytes_raw())
        sig = mldsa_sign.sign(secret, b"m", b"", b"\x00" * 32)
        oracle.public_key().verify(sig, b"m", b"")                              # raises on failure
        with self.assertRaises(Exception):
            oracle.public_key().verify(sig, b"n", b"")


class TestOffline(Env):
    def test_the_check_opens_no_socket(self):
        import socket
        real = socket.socket.connect

        def refuse(*a, **k):
            raise AssertionError("blind-check opened a network connection")
        socket.socket.connect = refuse
        try:
            receipt, packet = self.good_pair()
            self.assertEqual(self.verify(receipt, packet)[0], 0)
        finally:
            socket.socket.connect = real


if __name__ == "__main__":
    unittest.main()
