#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Offline license verifier: positive and negative controls, and `incierge license verify`."""
import contextlib
import io
import json
import os
import pathlib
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
from incierge import licensing as lic  # noqa: E402
from incierge.cli import main  # noqa: E402

NOW = time.time()


def run_cli(argv, env=None):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), mock.patch.dict(os.environ, env or {}, clear=False):
        rc = main(argv)
    return rc, out.getvalue(), err.getvalue()


class TestEd25519(unittest.TestCase):
    def test_rfc8032_vector_1(self):
        sk = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
        pk = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        sig = bytes.fromhex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46"
                            "bd25bf5f0595bbe24655141438e7a100b")
        got_pub, sign = g.ed_pub_and_sign(sk)
        self.assertEqual(got_pub, pk)
        self.assertEqual(sign(b""), sig)
        self.assertTrue(lic.ed25519_verify_pure(pk, b"", sig))
        self.assertFalse(lic.ed25519_verify_pure(pk, b"x", sig))
        bad = bytearray(sig)
        bad[0] ^= 1
        self.assertFalse(lic.ed25519_verify_pure(pk, b"", bytes(bad)))


class TestVerify(unittest.TestCase):
    def check(self, token, keyring=g.KEYRING):
        return lic.verify_license(token, keyring=keyring, now=NOW)

    def test_valid_token(self):
        res = self.check(g.mint(NOW))
        self.assertTrue(res.valid)
        self.assertEqual(res.claims["tier"], "pro")

    def test_embedded_keyring_is_exactly_the_production_public_key(self):
        # one entry only: a leftover test key or a second issuer would widen who can mint licenses
        self.assertEqual(lic.TRUSTED_KEYRING, {"prod-2026-01": "b434018129848a93f71109e4c250a12e8b269b1d01c2af02ef66c0aa79663a32"})

    def test_embedded_keyring_refuses_tokens_not_signed_by_the_production_key(self):
        res = lic.verify_license(g.mint(NOW), now=NOW)
        self.assertFalse(res.valid)
        self.assertEqual(res.reason, "unknown_key_id")
        forged = lic.verify_license(g.mint(NOW, key_id="prod-2026-01"), now=NOW)
        self.assertFalse(forged.valid)
        self.assertEqual(forged.reason, "bad_signature")

    def test_no_environment_or_file_path_supplies_a_key(self):
        with mock.patch.dict(os.environ, {"INCIERGE_LICENSE_PUBKEY": g.PUB.hex(), "INCIERGE_TRUSTED_KEYRING": json.dumps(g.KEYRING)}):
            res = lic.verify_license(g.mint(NOW), now=NOW)
        self.assertEqual(res.reason, "unknown_key_id")

    def test_negative_controls_each_have_their_own_reason(self):
        good = g.mint(NOW)
        payload, sig = good.rsplit(".", 1)
        tampered_sig = payload + "." + ("A" if sig[0] != "A" else "B") + sig[1:]
        cases = {
            "missing": ("", "missing"),
            "malformed": ("not-a-token", "malformed"),
            "expired": (g.mint(NOW, exp_delta=-10), "expired"),
            "bad_signature": (tampered_sig, "bad_signature"),
            "unknown_key_id": (g.mint(NOW, key_id="other"), "unknown_key_id"),
        }
        for name, (token, reason) in cases.items():
            res = self.check(token)
            self.assertFalse(res.valid, name)
            self.assertEqual(res.reason, reason, name)

    def test_wrong_signer_is_a_bad_signature(self):
        _pub2, sign2 = g.ed_pub_and_sign(b"x" * 32)
        self.assertEqual(self.check(g.mint(NOW, sign=sign2)).reason, "bad_signature")


class TestCli(unittest.TestCase):
    def test_no_key_set_is_invalid_rc_1(self):
        env = dict(os.environ)
        env.pop("INCIERGE_LICENSE_KEY", None)
        with mock.patch.dict(os.environ, env, clear=True):
            rc, out, _ = run_cli(["license", "verify", "--json"])
        self.assertEqual(rc, 1)
        self.assertEqual(json.loads(out)["reason"], "missing")

    def test_token_file_signed_by_an_untrusted_key_fails_closed(self):
        with tempfile.TemporaryDirectory() as td:
            p = pathlib.Path(td) / "tok"
            p.write_text(g.mint(NOW), encoding="utf-8")
            rc, out, _ = run_cli(["license", "verify", "--token-file", str(p), "--json"])
        self.assertEqual(rc, 1)
        self.assertEqual(json.loads(out)["reason"], "unknown_key_id")

    def test_token_file_with_trusted_key_is_valid(self):
        with tempfile.TemporaryDirectory() as td:
            p = pathlib.Path(td) / "tok"
            p.write_text(g.mint(NOW), encoding="utf-8")
            with mock.patch.dict(lic.TRUSTED_KEYRING, g.KEYRING):
                rc, out, _ = run_cli(["license", "verify", "--token-file", str(p), "--json"])
        self.assertEqual(rc, 0)
        self.assertTrue(json.loads(out)["valid"])

    def test_env_key_is_read(self):
        with mock.patch.dict(lic.TRUSTED_KEYRING, g.KEYRING):
            rc, out, _ = run_cli(["license", "verify"], env={"INCIERGE_LICENSE_KEY": g.mint(NOW)})
        self.assertEqual(rc, 0)
        self.assertIn("valid: tier=pro", out)

    def test_unreadable_token_file_is_rc_2(self):
        rc, out, err = run_cli(["license", "verify", "--token-file", "/nonexistent/incierge-token", "--json"])
        self.assertEqual(rc, 2)
        self.assertEqual(json.loads(out)["reason"], "token_file_unreadable")


if __name__ == "__main__":
    unittest.main()
