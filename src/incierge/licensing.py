# SPDX-License-Identifier: Apache-2.0
# -*- coding: utf-8 -*-
"""Offline Ed25519 signed-token verifier, an optional verification primitive: zero network, zero runtime
dependency, fail closed. No other incierge command calls it or depends on its result.

Token (env ``INCIERGE_LICENSE_KEY`` or ``incierge license verify --token-file``)::

    inc_lic_v1_<payload_b64url>.<sig_b64url>

* ``payload_b64url`` / ``sig_b64url`` are unpadded base64url (RFC 4648 section 5, no ``=``).
* payload = JSON object ``{sub, tier, seats, iat, exp, alg: "ed25519", key_id}``.
* The signed message is exactly the ASCII bytes of ``"inc_lic_v1_" + payload_b64url`` (the prefix and the
  base64url text as transmitted, NOT the decoded JSON — so JSON whitespace/ordering can never be re-interpreted
  after signing). ``sig`` is the 64-byte Ed25519 (RFC 8032, pure EdDSA, no prehash, no context) signature.

Algorithm agility (see ``crypto_agility`` and docs/pqc_hybrid_signatures.md): the payload ``alg`` may also be a
registered ML-DSA or hybrid id such as ``ml-dsa-65+ed25519``. A keyring value is either a hex string (Ed25519, the
original form) or ``{"alg": <id>, "key": <hex>}``. The key entry's algorithm must equal the token ``alg``: a
hybrid-registered key rejects an ``ed25519`` token with ``policy_downgrade``. For a composite ``alg`` the signature
part is ``b64url(u16be(len) || pq_sig || u16be(len) || ed_sig)`` (strict: truncation or trailing bytes is
``malformed_signature``) and both components must verify over the domain-separated message. ``alg: ed25519`` tokens
are verified exactly as before.

Trust anchor:``TRUSTED_KEYRING`` (key_id -> 32-byte public key, hex) embedded below. It holds exactly one
production public key, ``prod-2026-01``; a token naming any other key_id fails closed with ``unknown_key_id``. There is deliberately NO environment / file path that supplies a public key: such a
path would let anyone forge tokens. Tests pass ``keyring=`` to :func:`verify_license` instead. No private key and
no signer live in this module (a pure-Python signer exists only in the test helpers).

Ed25519 verification is pure Python (RFC 8032 section 5.1.7, reference arithmetic) so the project keeps
``dependencies = []``. Canonicality checks come first (S < L, A and R decode to curve points with y < p). The
check is the *cofactorless* equation ``[S]B == R + [k]A`` (RFC 8032 permits either form);
for honestly generated signatures both forms agree, and a token signer is always the one trusted party.

Never imports a network module.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import re
import time
from dataclasses import dataclass, field
from typing import Mapping

from . import crypto_agility as _ca

auto_publish = False   # nothing here publishes or sends anything

LICENSE_ENV = "INCIERGE_LICENSE_KEY"
TOKEN_PREFIX = "inc_lic_v1_"
ALG = "ed25519"
CLOCK_SKEW_S = 300     # iat may lie this far in the future (clock drift between issuer and customer host)

# key_id -> 32-byte Ed25519 public key (64 hex chars). Public halves only, added in a reviewed commit; a private key
# never appears here.
TRUSTED_KEYRING: dict[str, str] = {
    "prod-2026-01": "b434018129848a93f71109e4c250a12e8b269b1d01c2af02ef66c0aa79663a32",
}

REASONS = (
    "ok", "missing", "malformed", "bad_base64", "bad_json", "bad_fields", "alg_mismatch", "no_trusted_key",
    "unknown_key_id", "invalid_trusted_key", "bad_signature", "expired", "not_yet_valid", "bad_seats",
    "policy_downgrade", "malformed_signature",
)

_B64URL = re.compile(r"^[A-Za-z0-9_-]*$")


# ---------------------------------------------------------------- Ed25519 (RFC 8032), pure Python

_P = 2 ** 255 - 19
_L = 2 ** 252 + 27742317777372353535851937790883648493
_D = -121665 * pow(121666, _P - 2, _P) % _P
_I = pow(2, (_P - 1) // 4, _P)   # sqrt(-1)


def _inv(x: int) -> int:
    return pow(x, _P - 2, _P)


def _recover_x(y: int, sign: int) -> int | None:
    if y >= _P:
        return None
    x2 = (y * y - 1) * _inv(_D * y * y + 1) % _P
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P != 0:
        x = x * _I % _P
    if (x * x - x2) % _P != 0:
        return None
    if (x & 1) != sign:
        x = _P - x
    return x


_BY = 4 * _inv(5) % _P
_BX = _recover_x(_BY, 0)
_B = (_BX, _BY, 1, _BX * _BY % _P)          # extended coordinates (X, Y, Z, T)
_IDENT = (0, 1, 1, 0)


def _add(p, q):
    a = (p[1] - p[0]) * (q[1] - q[0]) % _P
    b = (p[1] + p[0]) * (q[1] + q[0]) % _P
    c = 2 * p[3] * q[3] * _D % _P
    d = 2 * p[2] * q[2] % _P
    e, f, g, h = b - a, d - c, d + c, b + a
    return (e * f % _P, g * h % _P, f * g % _P, e * h % _P)


def _mul(s: int, p):
    q = _IDENT
    while s > 0:
        if s & 1:
            q = _add(q, p)
        p = _add(p, p)
        s >>= 1
    return q


def _eq(p, q) -> bool:
    return (p[0] * q[2] - q[0] * p[2]) % _P == 0 and (p[1] * q[2] - q[1] * p[2]) % _P == 0


def _compress(p) -> bytes:
    zi = _inv(p[2])
    x, y = p[0] * zi % _P, p[1] * zi % _P
    return int.to_bytes(y | ((x & 1) << 255), 32, "little")


def _decompress(b: bytes):
    if len(b) != 32:
        return None
    y = int.from_bytes(b, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    x = _recover_x(y, sign)
    return None if x is None else (x, y, 1, x * y % _P)


def _h512_int(*parts: bytes) -> int:
    return int.from_bytes(hashlib.sha512(b"".join(parts)).digest(), "little")


def _public_key_acceptable(a_pt) -> bool:
    """Strict public-key policy: A must be a non-identity point of the prime-order subgroup (L*A == identity). That rejects the identity,
    every small-order (torsion) point and every mixed-order point. RFC 8032 section 5.1.7 does not require it, but with
    such a key the cofactorless equation can be satisfied without the private key (Wycheproof flags SmallOrderPublicKey /
    MixedOrderPublicKey as `acceptable`); a license verifier fails closed on them."""
    return (not _eq(a_pt, _IDENT)) and _eq(_mul(_L, a_pt), _IDENT)


def ed25519_verify_pure(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """RFC 8032 section 5.1.7 verification (cofactorless). False for any malformed input; never raises."""
    if len(public_key) != 32 or len(signature) != 64:
        return False
    a_pt = _decompress(public_key)
    r_pt = _decompress(signature[:32])
    s = int.from_bytes(signature[32:], "little")
    if a_pt is None or r_pt is None or s >= _L:       # non-canonical S (malleability) is rejected
        return False
    if not _public_key_acceptable(a_pt):               # small-order / mixed-order public key
        return False
    k = _h512_int(signature[:32], public_key, message) % _L
    return _eq(_mul(s, _B), _add(r_pt, _mul(k, a_pt)))


def _canonical_inputs(public_key: bytes, signature: bytes) -> bool:
    if not (len(public_key) == 32 and len(signature) == 64):
        return False
    a_pt = _decompress(public_key)
    return (a_pt is not None and _decompress(signature[:32]) is not None
            and int.from_bytes(signature[32:], "little") < _L and _public_key_acceptable(a_pt))


def ed25519_verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """Canonicality checks, then the pure-Python verification. False for any malformed input; never raises."""
    if not _canonical_inputs(public_key, signature):
        return False
    return ed25519_verify_pure(public_key, message, signature)


# ---------------------------------------------------------------- the token

@dataclass(frozen=True)
class LicenseResult:
    valid: bool
    reason: str
    claims: dict | None = None
    detail: str = field(default="", compare=False)

    def as_dict(self) -> dict:
        out = {"valid": self.valid, "reason": self.reason}
        if self.valid:
            out["claims"] = dict(self.claims or {})
        elif self.detail:
            out["detail"] = self.detail
        return out


def _bad(reason: str, detail: str = "") -> LicenseResult:
    return LicenseResult(False, reason, None, detail)


def b64url_decode(text: str) -> bytes | None:
    """Strict unpadded base64url: None for any non-canonical text (padding, foreign chars, stray trailing bits)."""
    if not isinstance(text, str) or not _B64URL.match(text) or len(text) % 4 == 1:
        return None
    try:
        raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except (binascii.Error, ValueError):
        return None
    if base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii") != text:
        return None
    return raw


def b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


# crypto_agility reason -> license reason (anything not listed is "bad_signature"; the detail keeps the exact code)
_LICENSE_REASON = {
    "unknown_algorithm": "alg_mismatch", "alg_mismatch": "alg_mismatch", "policy_downgrade": "policy_downgrade",
    "wrong_key_length": "invalid_trusted_key", "missing_component_key": "invalid_trusted_key",
}


def parse_keyring_entry(entry) -> tuple:
    """A keyring value is a hex string (Ed25519, the original form) or ``{"alg": <id>, "key": <hex>}``. Returns
    (alg, key_bytes), or (None, b"") for anything malformed."""
    if isinstance(entry, str):
        alg, text = ALG, entry
    elif isinstance(entry, Mapping) and isinstance(entry.get("alg"), str) and isinstance(entry.get("key"), str):
        alg, text = entry["alg"], entry["key"]
    else:
        return None, b""
    if alg not in _ca.REGISTRY:
        return None, b""
    try:
        return alg, bytes.fromhex(text)
    except ValueError:
        return alg if alg == ALG else None, b""


def _is_int(v) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def verify_license(token: str | None = None, *, keyring: Mapping[str, object] | None = None,
                   now: float | None = None) -> LicenseResult:
    """Verify one token. `token` None reads INCIERGE_LICENSE_KEY. `keyring` (key_id -> pubkey hex, or {"alg", "key"}) defaults to the
    embedded TRUSTED_KEYRING; it is a parameter for tests and is never read from the environment. Fail closed:
    valid is True only when every check passes. `now` is epoch seconds (injectable)."""
    if token is None:
        token = os.environ.get(LICENSE_ENV)
    token = (token or "").strip()
    if not token:
        return _bad("missing", f"{LICENSE_ENV} is not set")
    if not token.startswith(TOKEN_PREFIX) or token.count(".") != 1:
        return _bad("malformed", f"expected {TOKEN_PREFIX}<payload>.<signature>")
    signed, sig_b64 = token.rsplit(".", 1)
    payload_b64 = signed[len(TOKEN_PREFIX):]
    payload_raw, sig = b64url_decode(payload_b64), b64url_decode(sig_b64)
    if not payload_b64 or not sig_b64 or payload_raw is None or sig is None:
        return _bad("bad_base64", "payload or signature is not unpadded base64url")
    try:
        claims = json.loads(payload_raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return _bad("bad_json", "payload is not UTF-8 JSON")
    if not isinstance(claims, dict):
        return _bad("bad_json", "payload is not a JSON object")
    for name in ("sub", "tier", "alg", "key_id"):
        if not isinstance(claims.get(name), str) or not claims[name]:
            return _bad("bad_fields", f"{name} must be a non-empty string")
    for name in ("seats", "iat", "exp"):
        if not _is_int(claims.get(name)):
            return _bad("bad_fields", f"{name} must be an integer")
    alg = claims["alg"]
    if alg not in _ca.REGISTRY:
        return _bad("alg_mismatch", "alg is not a registered algorithm id")
    ring = TRUSTED_KEYRING if keyring is None else keyring
    if not ring:
        return _bad("no_trusted_key", "no trusted public key is embedded in this build")
    if claims["key_id"] not in ring:
        return _bad("unknown_key_id", "key_id is not in the trusted keyring")
    key_alg, pub = parse_keyring_entry(ring[claims["key_id"]])
    if key_alg is None:
        return _bad("invalid_trusted_key", "the keyring entry is not a registered-algorithm hex public key")
    signed_msg = (TOKEN_PREFIX + payload_b64).encode("ascii")
    if alg == ALG and key_alg == ALG:      # the original path, byte-for-byte unchanged
        if len(pub) != 32:
            return _bad("invalid_trusted_key", "the keyring entry is not a 32-byte hex public key")
        if not ed25519_verify(pub, signed_msg, sig):
            return _bad("bad_signature", "signature does not verify")
    else:
        refusal = _ca.check_policy(alg, key_alg)
        if refusal is not None:
            return _bad(_LICENSE_REASON.get(refusal.reason, "bad_signature"), refusal.detail)
        sig_arg = sig
        if _ca.is_composite(alg):
            sig_arg = _ca.parse_signature_container(alg, sig)
            if sig_arg is None:
                return _bad("malformed_signature", "composite signature container is truncated or has trailing bytes")
        res = _ca.verify(alg, pub, signed_msg, sig_arg, key_alg=key_alg)
        if not res.ok:
            return _bad(_LICENSE_REASON.get(res.reason, "bad_signature"), f"{res.reason}: {res.detail}")
    t = float(time.time() if now is None else now)
    if claims["exp"] <= t:
        return _bad("expired", "exp is not in the future")
    if claims["iat"] > t + CLOCK_SKEW_S:
        return _bad("not_yet_valid", "iat is in the future")
    if claims["seats"] < 1:
        return _bad("bad_seats", "seats must be at least 1")
    return LicenseResult(True, "ok", {k: claims[k] for k in ("sub", "tier", "seats", "iat", "exp", "alg", "key_id")})
