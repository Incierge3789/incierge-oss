#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Deterministic keys and the known-answer receipts of the Blind Diff Check. Standard library only.

Every key derives from a fixed test-only label via SHA-256; no private key is written to the fixture, only public keys,
packets, receipts and the trusted JWKS. The signing randomness is fixed (32 zero bytes), so the same input always gives
the same bytes and `--check` can compare. Usage: PYTHONPATH=src python3 tests/gen_blind_vectors.py [--check]"""
import hashlib
import json
import pathlib
import sys

from incierge import blind_check as bc
from incierge import wag

HERE = pathlib.Path(__file__).resolve().parent
OUT = HERE / "fixtures" / "blind_check_vectors.json"
NOW = 1_800_000_000
ISS = "https://issuer.test.invalid"
SUB = "workload/blind-check-1"
DIFF = b"diff --git a/f.txt b/f.txt\n--- a/f.txt\n+++ b/f.txt\n@@ -1 +1,2 @@\n a\n+b\n"
ITEMS = [{"id": "A1", "kind": "behavior", "text": "f.txt gains a second line"},
         {"id": "A2", "kind": "regression", "text": "the first line is unchanged"}]


def seed(label):
    return hashlib.sha256(("incierge-blind-vectors:" + label).encode()).digest()


def hybrid(label, alg=bc.DEFAULT_ALG):
    """(private key document, public key document) for a label."""
    return bc.generate_keypair(alg, seed(label + ":pq"), seed(label + ":ed"))


def wag_signer(label="wag/1"):
    return wag.Signer("EdDSA", seed(label))


def provenance(signer=None, iss=ISS, sub=SUB):
    signer = signer or wag_signer()
    token = wag.issue_wag(signer, iss=iss, sub=sub, aud=bc.AUDIENCE, ttl=60, jti="jti-fixed", now=NOW)
    res = wag.verify_wag(token, {signer.kid: signer.public_jwk()}, audience=bc.AUDIENCE, trusted_issuers=[iss], now=NOW + 1)
    return wag.provenance_record(res, verified_at=NOW + 1)


def packet_bytes(items=None, probes=None, diff=DIFF):
    items = ITEMS if items is None else items
    probes = [{"id": "A1", "rc": 0}, {"id": "A2", "rc": 0}] if probes is None else probes
    ci, _ = bc.clean_items(items)
    cp, _ = bc.clean_probes(probes)
    return bc.canonical(bc.build_packet(diff, ci, cp)) + b"\n"


def receipt_text(packet_raw, private, prov):
    receipt = bc.issue_receipt(packet_raw, bc.parse_packet(packet_raw), private, prov, rnd=b"\x00" * 32)
    return (bc.canonical(receipt) + b"\n").decode("utf-8")


def build():
    private, public = hybrid("signer/1")
    prov = provenance()
    good = packet_bytes()
    bad = packet_bytes(probes=[{"id": "A1", "rc": 0}, {"id": "A2", "rc": 1}])
    return {"schema": "incierge.blind_vectors.v1", "note": "test-only keys derived from fixed labels; no private material",
            "trusted_issuers": [ISS], "public_key": public, "jwks": json.loads(wag.export_jwks([wag_signer()])),
            "pass": {"packet": good.decode("utf-8"), "receipt": receipt_text(good, private, prov), "expect_rc": 0},
            "fail": {"packet": bad.decode("utf-8"), "receipt": receipt_text(bad, private, prov), "expect_rc": 1}}


def main(argv):
    text = json.dumps(build(), indent=2, sort_keys=True) + "\n"
    if "--check" in argv:
        return 0 if OUT.read_text(encoding="utf-8") == text else 1
    OUT.write_text(text, encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
