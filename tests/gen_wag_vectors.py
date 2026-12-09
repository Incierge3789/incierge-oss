#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Regenerate tests/fixtures/wag_vectors.json. Standard library only. Keys derive from fixed test-only labels via
SHA-256 (never written to the fixture: only public keys, tokens and verdicts are). The same file is committed to the
edge verifier's tests, so the Python and WebCrypto verifiers are judged on identical bytes.
Usage: PYTHONPATH=src python3 tests/gen_wag_vectors.py [--check]"""
import base64
import hashlib
import json
import pathlib
import sys

from incierge import wag

HERE = pathlib.Path(__file__).resolve().parent
OUT = HERE / "fixtures" / "wag_vectors.json"
NOW = 1_800_000_000
AUD = "https://incierge.jp/oauth/token"
ISS = "https://issuer.test.invalid"
OTHER_ISS = "https://other.test.invalid"


def key(alg, label):
    return wag.Signer(alg, hashlib.sha256(("incierge-wag-vectors:" + label).encode()).digest())


def tamper_sig_bit(token):
    h, c, s = token.split(".")
    raw = bytearray(base64.urlsafe_b64decode(s + "=" * (-len(s) % 4)))
    raw[40] ^= 0x01                      # one bit, inside S (EdDSA) / s (ES256)
    return ".".join((h, c, base64.urlsafe_b64encode(bytes(raw)).rstrip(b"=").decode()))


def _enc(obj):
    return wag.b64url(json.dumps(obj, sort_keys=True, separators=(",", ":")).encode())


def raw_token(header, claims, sig=b""):
    return _enc(header) + "." + _enc(claims) + "." + wag.b64url(sig)


def build():
    ed, es = key("EdDSA", "ed/1"), key("ES256", "es/1")
    stray_ed, stray_es = key("EdDSA", "ed/stray"), key("ES256", "es/stray")
    jwks = json.loads(wag.export_jwks([ed, es]))
    good = {"iss": ISS, "sub": "workload/build-7", "aud": AUD}

    def tok(s, **kw):
        return wag.issue_wag(s, now=NOW - 10, ttl=300, jti="jti-" + s.alg.lower(), **{**good, **kw})

    claims = {"iss": ISS, "sub": "workload/build-7", "aud": AUD, "iat": NOW - 10, "exp": NOW + 290, "jti": "jti-x"}
    vecs = []

    def add(name, token, ok, reason, why):
        # the token is stored as its dot-separated parts: a whole compact JWT in a file is shaped like a live credential
        # and trips secret scanners, and these are test-only values; readers join the parts with "."
        vecs.append({"name": name, "token_parts": token.split("."), "expect_ok": ok, "expect_reason": reason, "why": why})

    for s in (ed, es):
        a = s.alg.lower()
        add("good_" + a, tok(s), True, "ok", "a fresh assertion from a trusted issuer for this audience")
        add("neg_bitflip_" + a, tamper_sig_bit(tok(s)), False, "bad_signature", "one bit of the signature flipped")
        add("neg_expired_" + a, wag.issue_wag(s, now=NOW - 4000, ttl=300, jti="jti-exp", **good), False, "expired", "exp is in the past")
        add("neg_aud_" + a, tok(s, aud="https://elsewhere.test.invalid"), False, "aud_mismatch", "aud names another audience")
        add("neg_iss_" + a, tok(s, iss=OTHER_ISS), False, "unknown_iss", "signed correctly, issuer not trusted")
    add("neg_kid_eddsa", tok(stray_ed), False, "unknown_kid", "kid is not in the keyring")
    add("neg_kid_es256", tok(stray_es), False, "unknown_kid", "kid is not in the keyring")
    add("neg_alg_none", raw_token({"alg": "none", "kid": ed.kid, "typ": "JWT"}, claims), False, "alg_none", "alg none downgrade, empty signature")
    add("neg_alg_none_signed", raw_token({"alg": "None", "kid": ed.kid, "typ": "JWT"}, claims, b"\x01" * 64), False, "alg_none", "alg none with a signature part")
    add("neg_alg_hs256", raw_token({"alg": "HS256", "kid": ed.kid, "typ": "JWT"}, claims, b"\x02" * 32), False, "alg_not_allowed", "symmetric alg is never accepted")
    add("neg_alg_swap", raw_token({"alg": "ES256", "kid": ed.kid, "typ": "JWT"}, claims, b"\x03" * 64), False, "key_mismatch", "header alg disagrees with the key type")
    long_input = _enc({"alg": "EdDSA", "kid": ed.kid, "typ": "JWT"}) + "." + _enc(dict(claims, exp=NOW - 10 + 7200))
    add("neg_lifetime_eddsa", long_input + "." + wag.b64url(ed.sign(long_input.encode())), False, "lifetime_too_long", "exp - iat above 3600 s")
    add("neg_malformed", "not-a-jwt", False, "malformed", "not three dot-separated parts")
    return {"schema": "incierge.wag_vectors.v1", "note": "test-only keys derived from fixed labels; no private material",
            "now": NOW, "audience": AUD, "trusted_issuers": [ISS], "jwks": jwks, "vectors": vecs}


def main(argv):
    text = json.dumps(build(), indent=2, sort_keys=True) + "\n"
    if "--check" in argv:
        return 0 if OUT.read_text(encoding="utf-8") == text else 1
    OUT.write_text(text, encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
