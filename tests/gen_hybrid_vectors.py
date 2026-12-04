#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Regenerate tests/fixtures/hybrid_vectors.json (needs `cryptography` for ML-DSA signing; the tests themselves do
not). Keys derive from fixed test-only labels via SHA-256; no private key is written to the fixture, only public
keys and pre-made signatures / tokens. Usage: PYTHONPATH=src python3 tests/gen_hybrid_vectors.py"""
import hashlib
import importlib.util
import json
import pathlib

from cryptography.hazmat.primitives.asymmetric import mldsa as cm

from incierge import crypto_agility as ca
from incierge import licensing as lic

HERE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("_gitrepo", str(HERE / "_gitrepo.py"))
g = importlib.util.module_from_spec(spec)
spec.loader.exec_module(g)

IAT = 1_800_000_000          # fixed clock so the pre-made tokens stay valid; tests pass now=IAT + 100
EXP = IAT + 10 * 365 * 86400
MESSAGE = b"incierge hybrid test message"
CLASSES = {"ml-dsa-65": cm.MLDSA65PrivateKey, "ml-dsa-44": cm.MLDSA44PrivateKey}


def seed(label):
    return hashlib.sha256(("incierge-hybrid-vectors:" + label).encode()).digest()


def token(alg, key_id, sign_text):
    claims = {"sub": "cus_test", "tier": "pro", "seats": 1, "iat": IAT, "exp": EXP, "alg": alg, "key_id": key_id}
    p = lic.b64url_encode(json.dumps(claims, sort_keys=True).encode())
    return lic.TOKEN_PREFIX + p + "." + lic.b64url_encode(sign_text((lic.TOKEN_PREFIX + p).encode()))


def vector(pq):
    alg = f"{pq}+ed25519"
    sk = CLASSES[pq].from_seed_bytes(seed("pq:" + pq))
    pq_pub = sk.public_key().public_bytes_raw()
    ed_pub, ed_sign = g.ed_pub_and_sign(seed("ed:" + pq))
    signed = ca.hybrid_message(alg, MESSAGE)
    parts = {pq: sk.sign(signed, alg.encode()), "ed25519": ed_sign(signed)}

    def hybrid_container(text):
        s = ca.hybrid_message(alg, text)
        return ca.pack_signature_container(alg, {pq: sk.sign(s, alg.encode()), "ed25519": ed_sign(s)})

    return {
        "alg": alg, "pq_alg": pq, "key_id": "hyb-1", "message": MESSAGE.hex(),
        "pq_pub": pq_pub.hex(), "ed_pub": ed_pub.hex(), "public_key": (pq_pub + ed_pub).hex(),
        "composite_sig": ca.join_composite(alg, parts).hex(),
        "standalone_ed25519_sig": ed_sign(MESSAGE).hex(),        # valid Ed25519 over the raw message
        "standalone_pq_sig": sk.sign(MESSAGE).hex(),            # valid ML-DSA over the raw message, empty ctx
        "keyring_entry": {"alg": alg, "key": (pq_pub + ed_pub).hex()},
        "hybrid_token": token(alg, "hyb-1", hybrid_container),
        "ed25519_only_token": token("ed25519", "hyb-1", ed_sign),  # genuinely valid Ed25519 token, same key_id
    }


def main():
    out = {"generator": "tests/gen_hybrid_vectors.py", "seeds": "sha256('incierge-hybrid-vectors:pq:<set>' / ':ed:<set>')",
           "clock": {"iat": IAT, "exp": EXP, "verify_now": IAT + 100}, "no_private_keys": True,
           "vectors": {pq: vector(pq) for pq in CLASSES}}
    (HERE / "fixtures" / "hybrid_vectors.json").write_text(json.dumps(out, separators=(",", ":")) + "\n")


if __name__ == "__main__":
    main()
