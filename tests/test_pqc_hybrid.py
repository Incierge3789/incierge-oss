#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ML-DSA (FIPS 204) pure verifier, the hybrid ML-DSA + Ed25519 composite and its license-token wiring.

Positive known answers come from NIST ACVP (fixture) and RFC 8032; signatures for the cross-checks are made at test
time with `cryptography` (an independent oracle, never a dependency of the package) and the tests skip when it is
absent. Every negative control sits next to a positive control that uses the same helpers, so a rejection cannot be
an artifact of a broken helper."""
import hashlib
import json
import pathlib
import sys
import time
import unittest

import importlib.util  # noqa: E402

HERE = pathlib.Path(__file__).resolve().parent


def _load_helper():
    spec = importlib.util.spec_from_file_location("_gitrepo", str(HERE / "_gitrepo.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


g = _load_helper()
from incierge import crypto_agility as ca  # noqa: E402
from incierge import licensing as lic  # noqa: E402
from incierge import mldsa  # noqa: E402

try:
    from cryptography.hazmat.primitives.asymmetric import mldsa as _cm
except ImportError:
    _cm = None
need_oracle = unittest.skipIf(_cm is None, "cryptography ML-DSA oracle not installed")

NOW = time.time()
PRIV = {"ml-dsa-44": "MLDSA44PrivateKey", "ml-dsa-65": "MLDSA65PrivateKey", "ml-dsa-87": "MLDSA87PrivateKey"}
HYB = "ml-dsa-65+ed25519"


def seed32(label: str) -> bytes:
    return hashlib.sha256(("incierge-pqc-test:" + label).encode()).digest()


def oracle_verify(name, pk, msg, sig, ctx):
    """Independent ML-DSA verification (cryptography) used only to cross-check the pure implementation."""
    from cryptography.exceptions import InvalidSignature
    cls = getattr(_cm, PRIV[name].replace("Private", "Public"))
    try:
        cls.from_public_bytes(pk).verify(sig, msg, ctx)
        return True
    except InvalidSignature:
        return False
    except ValueError:
        return False


def flip(b: bytes, pos: int = 0, bit: int = 0) -> bytes:
    x = bytearray(b)
    x[pos] ^= 1 << bit
    return bytes(x)


def load_fixture(name):
    return json.loads((HERE / "fixtures" / name).read_text())


class V:
    """Pre-made hybrid vectors (tests/fixtures/hybrid_vectors.json, made once by gen_hybrid_vectors.py with the
    cryptography package). Loading them needs no third-party code: every hybrid control below runs without it."""

    def __init__(self, pq_name):
        d = load_fixture("hybrid_vectors.json")["vectors"][pq_name]
        self.d = d
        self.pq_name, self.alg = d["pq_alg"], d["alg"]
        self.msg = bytes.fromhex(d["message"])
        self.pub, self.pq_pub, self.ed_pub = (bytes.fromhex(d[k]) for k in ("public_key", "pq_pub", "ed_pub"))
        self.sig = bytes.fromhex(d["composite_sig"])
        self.ed_alone = bytes.fromhex(d["standalone_ed25519_sig"])
        self.pq_alone = bytes.fromhex(d["standalone_pq_sig"])
        self.parts = ca.split_composite(self.alg, self.sig, what="signature")
        self.keys = {self.pq_name: self.pq_pub, "ed25519": self.ed_pub}
        self.ring = {self.d["key_id"]: d["keyring_entry"]}
        self.token, self.ed_token = d["hybrid_token"], d["ed25519_only_token"]
        self.now = float(load_fixture("hybrid_vectors.json")["clock"]["verify_now"])


class Signer:
    """TEST-ONLY hybrid signer; every key is derived from a label at run time."""

    def __init__(self, pq_name="ml-dsa-65", label="k1"):
        self.pq_name = pq_name
        self.sk = getattr(_cm, PRIV[pq_name]).from_seed_bytes(seed32("pq:" + label))
        self.pq_pub = self.sk.public_key().public_bytes_raw()
        self.ed_pub, self._ed_sign = g.ed_pub_and_sign(seed32("ed:" + label))
        self.alg = f"{pq_name}+ed25519"

    def pub(self):
        return self.pq_pub + self.ed_pub

    def parts(self, message, alg=None):
        alg = alg or self.alg
        signed = ca.hybrid_message(alg, message)
        return {self.pq_name: self.sk.sign(signed, alg.encode()), "ed25519": self._ed_sign(signed)}

    def sig(self, message):
        return ca.join_composite(self.alg, self.parts(message))


class TestKnownAnswers(unittest.TestCase):
    def test_nist_acvp_sigver_cases(self):
        fx = load_fixture("nist_acvp_mldsa_sigver_fips204.json")
        cases = fx["cases"]
        self.assertTrue(cases, "unmeasurable: the fixture has no cases; an empty population is never read as zero findings")
        self.assertEqual(len(fx["source_sha256"]), 64)
        seen = {"pass": 0, "fail": 0}
        fail_reasons = set()
        for c in cases:
            pk, m, ctx, sig = (bytes.fromhex(c[k]) for k in ("pk", "message", "context", "signature"))
            if c["interface"] == "pure":
                ok, why = mldsa.verify_detailed(c["params"], pk, m, sig, ctx)
            else:
                self.assertEqual(c["interface"], "internal")
                ok, why = mldsa.verify_internal_detailed(c["params"], pk, m, sig)
            self.assertEqual(ok, c["pass"], f"tg {c['tgId']} tc {c['tcId']} {c['params']} {c['interface']}: {why}")
            seen["pass" if c["pass"] else "fail"] += 1
            if not ok:
                fail_reasons.add(why)
        self.assertGreaterEqual(seen["pass"], 6)
        self.assertGreaterEqual(seen["fail"], 20)
        self.assertIn("malformed_hint", fail_reasons)       # the hint-encoding rejection is exercised by NIST data
        self.assertIn("c_tilde_mismatch", fail_reasons)
        for name in ("ml-dsa-44", "ml-dsa-65", "ml-dsa-87"):
            sub = [c for c in cases if c["params"] == name]
            self.assertTrue(any(c["pass"] for c in sub) and any(not c["pass"] for c in sub), name)

    def test_nist_cases_through_default_backend_agree(self):
        for c in load_fixture("nist_acvp_mldsa_sigver_fips204.json")["cases"]:
            if c["interface"] != "pure":
                continue
            pk, m, ctx, sig = (bytes.fromhex(c[k]) for k in ("pk", "message", "context", "signature"))
            self.assertEqual(mldsa.verify(c["params"], pk, m, sig, ctx), c["pass"])
            self.assertEqual(mldsa.verify(c["params"], pk, m, sig, ctx), c["pass"])

    def test_rfc8032_ed25519_vectors(self):
        vecs = load_fixture("rfc8032_ed25519_vectors.json")["vectors"]
        self.assertTrue(vecs, "unmeasurable: no vectors; an empty population is never read as zero findings")
        for v in vecs:
            pk, m, sig = bytes.fromhex(v["pk"]), bytes.fromhex(v["message"]), bytes.fromhex(v["signature"])
            self.assertTrue(lic.ed25519_verify(pk, m, sig), v["name"])
            self.assertTrue(ca.verify("ed25519", pk, m, sig).ok, v["name"])
            self.assertFalse(lic.ed25519_verify(pk, m + b"x", sig), v["name"])
            self.assertFalse(lic.ed25519_verify(pk, m, flip(sig, 3)), v["name"])


@need_oracle
class TestMldsaCrossCheck(unittest.TestCase):
    def test_signatures_from_oracle_verify_and_bitflips_reject(self):
        for name in PRIV:
            sk = getattr(_cm, PRIV[name]).from_seed_bytes(seed32("x:" + name))
            pk = sk.public_key().public_bytes_raw()
            msg = b"cross-check message for " + name.encode()
            sig = sk.sign(msg, b"ctx")
            self.assertEqual((len(pk), len(sig)), (mldsa.PARAMS[name].pk_len, mldsa.PARAMS[name].sig_len))
            self.assertEqual(mldsa.verify_detailed(name, pk, msg, sig, b"ctx"), (True, "ok"))
            self.assertTrue(oracle_verify(name, pk, msg, sig, b"ctx"))
            self.assertFalse(mldsa.verify(name, pk, msg, sig, b"other"))                 # wrong ctx
            self.assertFalse(mldsa.verify_detailed(name, pk, flip(msg, 2), sig, b"ctx")[0])
            self.assertFalse(mldsa.verify_detailed(name, flip(pk, 40, 3), msg, sig, b"ctx")[0])
            for pos in (0, len(sig) // 2, len(sig) - 1):
                bad = flip(sig, pos, 5)
                pure = mldsa.verify_detailed(name, pk, msg, bad, b"ctx")[0]
                self.assertIs(pure, False, f"{name} sig byte {pos}")
                self.assertIs(oracle_verify(name, pk, msg, bad, b"ctx"), pure)   # implementations agree

    def test_oracle_and_pure_agree_on_valid(self):
        sk = _cm.MLDSA65PrivateKey.from_seed_bytes(seed32("agree"))
        pk = sk.public_key().public_bytes_raw()
        sig = sk.sign(b"m", b"")
        self.assertTrue(mldsa.verify("ml-dsa-65", pk, b"m", sig))
        self.assertTrue(oracle_verify("ml-dsa-65", pk, b"m", sig, b""))

    def test_pure_verify_timing_budget(self):
        for name in PRIV:
            sk = getattr(_cm, PRIV[name]).generate()
            pk, sig = sk.public_key().public_bytes_raw(), sk.sign(b"t")
            t0 = time.perf_counter()
            ok = mldsa.verify_detailed(name, pk, b"t", sig)[0]
            dt = time.perf_counter() - t0
            self.assertTrue(ok)
            self.assertLess(dt, 2.0, f"{name} pure verify took {dt:.3f}s")
            print(f"[timing] pure {name} verify {dt * 1000:.1f} ms", file=sys.stderr)

    def test_context_length_boundary_with_a_255_byte_context(self):
        sk = _cm.MLDSA65PrivateKey.from_seed_bytes(seed32("ctx"))
        pk = sk.public_key().public_bytes_raw()
        sig255 = sk.sign(b"m", b"c" * 255)
        self.assertEqual(mldsa.verify_detailed("ml-dsa-65", pk, b"m", sig255, b"c" * 255), (True, "ok"))
        self.assertEqual(mldsa.verify_detailed("ml-dsa-65", pk, b"m", sig255, b"c" * 256), (False, "context_too_long"))

    def test_fixture_components_cross_checked_by_oracle(self):
        v = V("ml-dsa-65")
        signed = ca.hybrid_message(v.alg, v.msg)
        self.assertTrue(oracle_verify("ml-dsa-65", v.pq_pub, signed, v.parts["ml-dsa-65"], v.alg.encode()))
        self.assertTrue(oracle_verify("ml-dsa-65", v.pq_pub, v.msg, v.pq_alone, b""))

    def test_fresh_signer_hybrid_roundtrip(self):
        s = Signer()
        r = ca.verify(HYB, s.pub(), b"fresh", s.sig(b"fresh"))
        self.assertEqual((r.ok, r.components), (True, {"ml-dsa-65": True, "ed25519": True}))


class TestMldsaDecodingNoOracle(unittest.TestCase):
    """Strict-decoding controls built from the pre-made standalone ML-DSA-65 signature (no third-party code)."""

    @classmethod
    def setUpClass(cls):
        cls.v = V("ml-dsa-65")
        cls.p = mldsa.PARAMS["ml-dsa-65"]

    def test_valid_standalone_pq_signature_positive_control(self):
        self.assertEqual(mldsa.verify_detailed("ml-dsa-65", self.v.pq_pub, self.v.msg, self.v.pq_alone), (True, "ok"))

    def test_context_too_long(self):
        r = mldsa.verify_detailed("ml-dsa-65", self.v.pq_pub, self.v.msg, self.v.pq_alone, b"c" * 256)
        self.assertEqual(r, (False, "context_too_long"))
        self.assertIs(mldsa.verify("ml-dsa-65", self.v.pq_pub, self.v.msg, self.v.pq_alone, b"c" * 256), False)
        self.assertIs(mldsa.verify("ml-dsa-65", self.v.pq_pub, self.v.msg, self.v.pq_alone, b"c" * 255), False)  # wrong ctx

    def test_malformed_hint_encodings_rejected(self):
        p, sig, pk, m = self.p, self.v.pq_alone, self.v.pq_pub, self.v.msg
        hint0 = p.sig_len - (p.omega + p.k)
        cases = {
            "count above omega": flip_set(sig, hint0 + p.omega, p.omega + 1),
            "counts decreasing": flip_set(flip_set(sig, hint0 + p.omega, 3), hint0 + p.omega + 1, 1),
            "nonzero padding after last hint": flip_set(sig, hint0 + p.omega - 1, 7),
        }
        two = bytearray(sig[:hint0] + bytes(p.omega + p.k))
        two[hint0], two[hint0 + 1] = 9, 9
        for r in range(p.k):
            two[hint0 + p.omega + r] = 2
        cases["indices not strictly increasing"] = bytes(two)
        for label, bad in cases.items():
            self.assertEqual(mldsa.verify_detailed("ml-dsa-65", pk, m, bad), (False, "malformed_hint"), label)

    def test_bitflips_reject(self):
        for pos in (0, 1000, len(self.v.pq_alone) - 1):
            self.assertIs(mldsa.verify("ml-dsa-65", self.v.pq_pub, self.v.msg, flip(self.v.pq_alone, pos, 2)), False, pos)
        self.assertIs(mldsa.verify("ml-dsa-65", flip(self.v.pq_pub, 40), self.v.msg, self.v.pq_alone), False)
        self.assertIs(mldsa.verify("ml-dsa-65", self.v.pq_pub, flip(self.v.msg, 1), self.v.pq_alone), False)

    def test_exact_lengths(self):
        pk, sig, m = self.v.pq_pub, self.v.pq_alone, self.v.msg
        self.assertEqual(mldsa.verify_detailed("ml-dsa-65", pk + b"\0", m, sig), (False, "bad_public_key_length"))
        self.assertEqual(mldsa.verify_detailed("ml-dsa-65", pk[:-1], m, sig), (False, "bad_public_key_length"))
        self.assertEqual(mldsa.verify_detailed("ml-dsa-65", pk, m, sig + b"\0"), (False, "bad_signature_length"))
        self.assertEqual(mldsa.verify_detailed("ml-dsa-65", pk, m, sig[:-1]), (False, "bad_signature_length"))
        self.assertEqual(mldsa.verify_detailed("ml-dsa-99", pk, m, sig), (False, "unknown_parameter_set"))
        self.assertEqual(mldsa.verify_detailed("ml-dsa-65", None, m, sig), (False, "bad_input_type"))

    def test_other_parameter_set_fixture(self):
        v = V("ml-dsa-44")
        self.assertEqual(mldsa.verify_detailed("ml-dsa-44", v.pq_pub, v.msg, v.pq_alone), (True, "ok"))
        self.assertIs(mldsa.verify("ml-dsa-44", v.pq_pub, v.msg, flip(v.pq_alone, 50)), False)


def flip_set(b: bytes, pos: int, value: int) -> bytes:
    x = bytearray(b)
    x[pos] = value
    return bytes(x)


class TestHybrid(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.v = V("ml-dsa-65")

    def test_fixture_is_not_vacuous(self):
        v = self.v
        self.assertEqual((len(v.pub), len(v.sig)), (ca.REGISTRY[HYB].pk_len, ca.REGISTRY[HYB].sig_len))
        self.assertEqual(v.alg, HYB)
        self.assertNotEqual(v.ed_alone, v.parts["ed25519"])      # the in-composite component is a different signature

    def test_positive_control_both_valid(self):
        v = self.v
        r = ca.verify(HYB, v.pub, v.msg, v.sig)
        self.assertIs(r.ok, True)
        self.assertEqual(r.reason, "ok")
        self.assertEqual(r.components, {"ml-dsa-65": True, "ed25519": True})
        self.assertIs(ca.verify(HYB, v.keys, v.msg, v.parts).ok, True)      # mapping form agrees
        self.assertIs(ca.verify(HYB, v.pub, v.msg, v.sig, key_alg=HYB, require_hybrid=True).ok, True)

    def test_registered_sizes(self):
        self.assertEqual((ca.REGISTRY[HYB].pk_len, ca.REGISTRY[HYB].sig_len), (1952 + 32, 3309 + 64))
        for n in PRIV:
            self.assertEqual(ca.REGISTRY[n + "+ed25519"].pk_len, mldsa.PARAMS[n].pk_len + 32)

    def test_classical_only_tampered(self):
        v = self.v
        bad = ca.join_composite(HYB, {**v.parts, "ed25519": flip(v.parts["ed25519"], 5)})
        r = ca.verify(HYB, v.pub, v.msg, bad)
        self.assertIs(r.ok, False)
        self.assertEqual(r.reason, "component_signature_invalid")
        # mutation control: the ML-DSA half is intact, so an OR-combiner would have accepted this signature
        self.assertEqual(r.components, {"ml-dsa-65": True, "ed25519": False})
        self.assertIs(any(r.components.values()), True)
        self.assertIs(all(r.components.values()), False)

    def test_pqc_only_tampered(self):
        v = self.v
        bad = ca.join_composite(HYB, {**v.parts, "ml-dsa-65": flip(v.parts["ml-dsa-65"], 100)})
        r = ca.verify(HYB, v.pub, v.msg, bad)
        self.assertIs(r.ok, False)
        self.assertEqual(r.reason, "component_signature_invalid")
        self.assertEqual(r.components, {"ml-dsa-65": False, "ed25519": True})
        self.assertIs(any(r.components.values()), True)

    def test_message_tampered_fails_both_components(self):
        r = ca.verify(HYB, self.v.pub, self.v.msg + b"!", self.v.sig)
        self.assertIs(r.ok, False)
        self.assertEqual(r.components, {"ml-dsa-65": False, "ed25519": False})

    def test_public_key_bitflips_reject(self):
        for pos in (10, 1952 + 3):       # inside the ML-DSA key, inside the Ed25519 key
            r = ca.verify(HYB, flip(self.v.pub, pos), self.v.msg, self.v.sig)
            self.assertIs(r.ok, False, pos)

    def test_ed25519_component_missing(self):
        v = self.v
        r = ca.verify(HYB, v.keys, v.msg, {"ml-dsa-65": v.parts["ml-dsa-65"]})
        self.assertIs(r.ok, False)
        self.assertEqual(r.reason, "missing_component_signature")
        self.assertIn("ed25519", r.detail)
        r2 = ca.verify(HYB, v.pub, v.msg, {"ml-dsa-65": v.parts["ml-dsa-65"], "ed25519": b""})
        self.assertEqual((r2.ok, r2.reason), (False, "missing_component_signature"))

    def test_mldsa_component_missing(self):
        v = self.v
        r = ca.verify(HYB, v.keys, v.msg, {"ed25519": v.parts["ed25519"]})
        self.assertIs(r.ok, False)
        self.assertEqual(r.reason, "missing_component_signature")
        self.assertIn("ml-dsa-65", r.detail)

    def test_component_key_missing(self):
        v = self.v
        r = ca.verify(HYB, {"ml-dsa-65": v.pq_pub}, v.msg, v.parts)
        self.assertEqual((r.ok, r.reason), (False, "missing_component_key"))
        r = ca.verify(HYB, {"ed25519": v.ed_pub}, v.msg, v.parts)
        self.assertEqual((r.ok, r.reason), (False, "missing_component_key"))

    def test_downgrade_hybrid_key_with_classical_or_pqc_only(self):
        v = self.v
        r = ca.verify("ed25519", v.ed_pub, v.msg, v.ed_alone, key_alg=HYB)
        self.assertEqual((r.ok, r.reason), (False, "policy_downgrade"))
        r = ca.verify("ml-dsa-65", v.pq_pub, v.msg, v.pq_alone, key_alg=HYB)
        self.assertEqual((r.ok, r.reason), (False, "policy_downgrade"))
        # the standalone signatures are individually valid, so it is the policy, not the crypto, that rejects
        self.assertIs(ca.verify("ed25519", v.ed_pub, v.msg, v.ed_alone).ok, True)
        self.assertIs(ca.verify("ml-dsa-65", v.pq_pub, v.msg, v.pq_alone).ok, True)
        r = ca.verify("ed25519", v.ed_pub, v.msg, v.ed_alone, require_hybrid=True)
        self.assertEqual((r.ok, r.reason), (False, "policy_downgrade"))

    def test_component_stripped_and_replayed_as_standalone(self):
        v = self.v
        r = ca.verify("ed25519", v.ed_pub, v.msg, v.parts["ed25519"])
        self.assertEqual((r.ok, r.reason), (False, "component_signature_invalid"))
        r = ca.verify("ml-dsa-65", v.pq_pub, v.msg, v.parts["ml-dsa-65"])
        self.assertEqual((r.ok, r.reason), (False, "component_signature_invalid"))
        # same bytes over the signed layout and ctx do verify: the domain separation is what rejected the replay
        signed = ca.hybrid_message(HYB, v.msg)
        self.assertIs(lic.ed25519_verify(v.ed_pub, signed, v.parts["ed25519"]), True)
        self.assertIs(mldsa.verify("ml-dsa-65", v.pq_pub, signed, v.parts["ml-dsa-65"], HYB.encode()), True)
        self.assertIs(mldsa.verify("ml-dsa-65", v.pq_pub, signed, v.parts["ml-dsa-65"], b""), False)

    def test_composite_id_is_bound_into_the_message(self):
        v = self.v
        other = "ml-dsa-87+ed25519"
        self.assertNotEqual(ca.hybrid_message(HYB, v.msg), ca.hybrid_message(other, v.msg))
        self.assertIs(lic.ed25519_verify(v.ed_pub, ca.hybrid_message(other, v.msg), v.parts["ed25519"]), False)
        self.assertIs(mldsa.verify("ml-dsa-65", v.pq_pub, ca.hybrid_message(HYB, v.msg), v.parts["ml-dsa-65"],
                                   other.encode()), False)

    def test_unknown_algorithm(self):
        v = self.v
        for alg in ("ml-dsa-65+rsa", "rsa", "", "ED25519", "ml-dsa-65+ed25519+x", None, 7):
            r = ca.verify(alg, v.pub, v.msg, v.sig)
            self.assertIs(r.ok, False, repr(alg))
            self.assertIn(r.reason, ("unknown_algorithm", "bad_input_type"), repr(alg))
        self.assertEqual(ca.verify("ml-dsa-65+rsa", v.pub, v.msg, v.sig).reason, "unknown_algorithm")
        self.assertEqual(ca.verify(HYB, v.pub, v.msg, v.sig, key_alg="xyz").reason, "unknown_algorithm")

    def test_wrong_key_length(self):
        v = self.v
        for bad in (v.pub[:-1], v.pub + b"\0", b"", v.pq_pub):
            r = ca.verify(HYB, bad, v.msg, v.sig)
            self.assertEqual((r.ok, r.reason), (False, "wrong_key_length"))
        r = ca.verify(HYB, {"ml-dsa-65": v.pq_pub[:-1], "ed25519": v.ed_pub}, v.msg, v.sig)
        self.assertEqual((r.ok, r.reason), (False, "wrong_key_length"))
        r = ca.verify("ed25519", v.ed_pub[:-1], v.msg, v.ed_alone)
        self.assertEqual((r.ok, r.reason), (False, "wrong_key_length"))

    def test_wrong_signature_length(self):
        v = self.v
        for bad in (v.sig[:-1], v.sig + b"\0", b"", v.sig[:3309]):
            r = ca.verify(HYB, v.pub, v.msg, bad)
            self.assertEqual((r.ok, r.reason), (False, "wrong_signature_length"))
        r = ca.verify("ed25519", v.ed_pub, v.msg, v.ed_alone[:63])
        self.assertEqual((r.ok, r.reason), (False, "wrong_signature_length"))

    def test_key_alg_mismatch_not_downgrade(self):
        v = self.v
        r = ca.verify("ml-dsa-87+ed25519", v.pub, v.msg, v.sig, key_alg=HYB)
        self.assertEqual((r.ok, r.reason), (False, "alg_mismatch"))
        r = ca.verify(HYB, v.pub, v.msg, v.sig, key_alg="ed25519")
        self.assertEqual((r.ok, r.reason), (False, "alg_mismatch"))

    def test_hostile_inputs_never_raise(self):
        v = self.v
        hostile = [None, 5, "x", [], {}, object(), b"", b"\xff" * 10_000, {"ml-dsa-65": None},
                   {"ml-dsa-65": 3, "ed25519": b"x"}, {1: b"a"}]
        for key in hostile:
            for sig in hostile:
                for msg in (b"m", None, 3):
                    r = ca.verify(HYB, key, msg, sig)
                    self.assertIs(r.ok, False)
                    self.assertIn(r.reason, ca.REASONS)
        r = ca.verify(HYB, {**v.keys, "extra": b"x"}, v.msg, v.parts)
        self.assertIs(r.ok, False)

    def test_judges_false_side(self):
        self.assertIs(ca.is_composite("ed25519"), False)
        self.assertIs(ca.is_composite("ml-dsa-65"), False)
        self.assertIs(ca.is_composite("nope"), False)
        self.assertIs(ca.is_composite(None), False)
        self.assertIs(ca.is_composite(HYB), True)
        self.assertIsNone(ca.check_policy(HYB, HYB))
        self.assertEqual(ca.check_policy("ed25519", HYB).reason, "policy_downgrade")
        self.assertEqual(ca.check_policy("ed25519", None, True).reason, "policy_downgrade")
        self.assertIsNone(ca.check_policy("ed25519", "ed25519"))

    def test_container_roundtrip_and_strictness(self):
        v = self.v
        raw = ca.pack_signature_container(HYB, v.parts)
        self.assertEqual(ca.parse_signature_container(HYB, raw), v.parts)
        self.assertIsNone(ca.parse_signature_container(HYB, raw + b"\0"))
        self.assertIsNone(ca.parse_signature_container(HYB, raw[:-1]))
        self.assertIsNone(ca.parse_signature_container(HYB, b""))
        self.assertIsNone(ca.parse_signature_container("ed25519", raw))
        self.assertIsNone(ca.parse_signature_container(HYB, None))

    def test_other_parameter_sets(self):
        v = V("ml-dsa-44")
        self.assertIs(ca.verify(v.alg, v.pub, v.msg, v.sig).ok, True)
        bad = ca.join_composite(v.alg, {**v.parts, "ed25519": flip(v.parts["ed25519"], 0)})
        r = ca.verify(v.alg, v.pub, v.msg, bad)
        self.assertEqual((r.ok, r.reason, r.components), (False, "component_signature_invalid",
                                                          {"ml-dsa-44": True, "ed25519": False}))
        bad = ca.join_composite(v.alg, {**v.parts, "ml-dsa-44": flip(v.parts["ml-dsa-44"], 0)})
        self.assertEqual(ca.verify(v.alg, v.pub, v.msg, bad).components, {"ml-dsa-44": False, "ed25519": True})


class TestLicenseHybrid(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.v = V("ml-dsa-65")

    def check(self, tok, ring=None):
        return lic.verify_license(tok, keyring=ring or self.v.ring, now=self.v.now)

    def repack(self, mutate):
        head, sig = self.v.token.rsplit(".", 1)
        parts = ca.parse_signature_container(HYB, lic.b64url_decode(sig))
        return head + "." + lic.b64url_encode(ca.pack_signature_container(HYB, mutate(parts)))

    def test_hybrid_token_valid(self):
        r = self.check(self.v.token)
        self.assertIs(r.valid, True)
        self.assertEqual(r.claims["alg"], HYB)

    def test_classic_token_still_valid_with_plain_hex_keyring(self):
        v = self.v
        self.assertIs(self.check(v.ed_token, {"hyb-1": v.ed_pub.hex()}).valid, True)
        self.assertIs(lic.verify_license(g.mint(v.now), keyring=g.KEYRING, now=v.now).valid, True)

    def test_hybrid_key_rejects_ed25519_only_token_as_downgrade(self):
        v = self.v
        r = self.check(v.ed_token)               # alg ed25519, signature genuinely valid, key registered as hybrid
        self.assertIs(r.valid, False)
        self.assertEqual(r.reason, "policy_downgrade")
        # same token under a plain ed25519 entry is accepted: the key registration alone caused the rejection
        self.assertIs(self.check(v.ed_token, {"hyb-1": v.ed_pub.hex()}).valid, True)

    def test_hybrid_token_against_ed25519_key_is_alg_mismatch(self):
        r = self.check(self.v.token, {"hyb-1": self.v.ed_pub.hex()})
        self.assertEqual((r.valid, r.reason), (False, "alg_mismatch"))

    def test_hybrid_token_tampered_components(self):
        r = self.check(self.repack(lambda p: {**p, "ed25519": flip(p["ed25519"], 1)}))
        self.assertEqual((r.valid, r.reason), (False, "bad_signature"))
        self.assertIn("ed25519", r.detail)
        r = self.check(self.repack(lambda p: {**p, "ml-dsa-65": flip(p["ml-dsa-65"], 9)}))
        self.assertEqual((r.valid, r.reason), (False, "bad_signature"))
        self.assertIn("ml-dsa-65", r.detail)

    def test_hybrid_token_payload_tampered(self):
        head, sig = self.v.token.rsplit(".", 1)
        payload = lic.b64url_decode(head[len(lic.TOKEN_PREFIX):])
        forged = lic.TOKEN_PREFIX + lic.b64url_encode(payload.replace(b'"seats": 1', b'"seats": 9')) + "." + sig
        self.assertNotEqual(forged, self.v.token)
        r = self.check(forged)
        self.assertEqual((r.valid, r.reason), (False, "bad_signature"))

    def test_hybrid_token_missing_component(self):
        r = self.check(self.repack(lambda p: {"ml-dsa-65": p["ml-dsa-65"]}))
        self.assertEqual((r.valid, r.reason), (False, "bad_signature"))
        self.assertIn("missing_component_signature", r.detail)
        r = self.check(self.repack(lambda p: {"ed25519": p["ed25519"]}))
        self.assertIn("missing_component_signature", r.detail)

    def test_hybrid_token_malformed_container(self):
        head, sig = self.v.token.rsplit(".", 1)
        raw = lic.b64url_decode(sig)
        for bad in (raw + b"\0", raw[:-1], raw[:2], b"\0"):
            r = self.check(head + "." + lic.b64url_encode(bad))
            self.assertEqual((r.valid, r.reason), (False, "malformed_signature"))

    def test_expired_hybrid_token(self):
        r = lic.verify_license(self.v.token, keyring=self.v.ring, now=self.v.now + 20 * 365 * 86400)
        self.assertEqual((r.valid, r.reason), (False, "expired"))

    def test_unknown_alg_token(self):
        head, _ = self.v.token.rsplit(".", 1)
        payload = lic.b64url_decode(head[len(lic.TOKEN_PREFIX):]).replace(HYB.encode(), b"ml-dsa-65+rsa")
        tok = lic.TOKEN_PREFIX + lic.b64url_encode(payload) + "." + lic.b64url_encode(b"x" * 64)
        r = self.check(tok)
        self.assertEqual((r.valid, r.reason), (False, "alg_mismatch"))

    def test_bad_keyring_entries(self):
        v = self.v
        for entry in ({"alg": HYB, "key": v.pub[:-1].hex()}, {"alg": HYB, "key": "zz"}, {"alg": "nope", "key": "00"},
                      {"alg": HYB}, 5, None, ["x"]):
            r = self.check(v.token, {"hyb-1": entry})
            self.assertEqual((r.valid, r.reason), (False, "invalid_trusted_key"), repr(entry)[:40])

    def test_production_keyring_untouched(self):
        self.assertEqual(sorted(lic.TRUSTED_KEYRING), ["prod-2026-01"])
        self.assertIsInstance(lic.TRUSTED_KEYRING["prod-2026-01"], str)
        self.assertEqual(lic.parse_keyring_entry(lic.TRUSTED_KEYRING["prod-2026-01"])[0], "ed25519")
        self.assertEqual(lic.parse_keyring_entry({"alg": "ed25519"}), (None, b""))
        self.assertEqual(lic.verify_license(self.v.token, now=self.v.now).reason, "unknown_key_id")


if __name__ == "__main__":
    unittest.main()
