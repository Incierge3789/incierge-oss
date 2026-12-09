# SPDX-License-Identifier: Apache-2.0
# -*- coding: utf-8 -*-
"""Workload authorization grant (WAG) primitives: issue and verify short-lived signed workload identity assertions
offline. Standard library only, zero network, fail closed.

An assertion is a compact JWS (RFC 7515) in the RFC 7523 ``urn:ietf:params:oauth:grant-type:jwt-bearer`` shape.

* header: ``{"alg": "EdDSA" | "ES256", "kid": <RFC 7638 thumbprint>, "typ": "JWT"}``
* claims: ``iss`` ``sub`` ``aud`` ``exp`` ``jti`` and ``iat`` (``aud`` may be a string or a list of strings)
* ``EdDSA`` = Ed25519 (RFC 8032, pure); ``ES256`` = ECDSA P-256 / SHA-256 with RFC 6979 deterministic nonces, the
  signature being the 64-byte ``r || s`` (RFC 7515 appendix A.3).

Verification is against a local RFC 7517 JWKS file: public keys only, ``kid`` = the RFC 7638 JWK thumbprint, so
the same file is served as a static document or handed over on a closed network. A header that names ``none`` or any
algorithm outside the two above is refused before a key is looked up; nothing in a token (``jwk`` / ``jku`` / ``x5u``)
ever supplies a key. The signature is checked before any claim is trusted.

Verdicts are fixed-vocabulary reason codes (:data:`REASONS`), never the caller's text. Exit contract of the CLI
(``incierge wag``): 0 = pass, 1 = fail, 2 = unmeasurable (the keyring or token cannot be read; never read as a pass).

Ed25519 arithmetic is shared with :mod:`incierge.licensing`; the P-256 arithmetic below is affine and written for
clarity, not speed (a verification is a few milliseconds of integer work).
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import time
from dataclasses import dataclass, field
from typing import Dict, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import urlencode

from . import licensing as _lic

auto_publish = False   # nothing here publishes or sends anything

GRANT_TYPE = "urn:ietf:params:oauth:grant-type:jwt-bearer"
ALGS = ("EdDSA", "ES256")
MAX_LIFETIME_S = 3600     # a workload assertion is short-lived: exp - iat above this is refused
CLOCK_SKEW_S = 60         # iat / nbf may lie this far in the future
MAX_TOKEN_CHARS = 8192
PROVENANCE_SCHEMA = "incierge.wag_provenance.v1"

REASONS = (
    "ok", "malformed", "bad_header", "alg_none", "alg_not_allowed", "unknown_kid", "key_mismatch", "bad_signature",
    "bad_claims", "unknown_iss", "expired", "not_yet_valid", "lifetime_too_long", "aud_mismatch",
)


class WagUnmeasurable(Exception):
    """The keyring, key file or token could not be read: the check did not run (CLI rc 2), never a pass."""


# ---------------------------------------------------------------- ECDSA P-256 (affine, standard library)

_P = 2 ** 256 - 2 ** 224 + 2 ** 192 + 2 ** 96 - 1
_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
_A = _P - 3
_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
_G = (0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
      0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5)


def _on_curve(pt) -> bool:
    x, y = pt
    return 0 <= x < _P and 0 <= y < _P and (y * y - (x * x * x + _A * x + _B)) % _P == 0


def _p256_add(p, q):
    if p is None:
        return q
    if q is None:
        return p
    if p[0] == q[0]:
        if (p[1] + q[1]) % _P == 0:
            return None
        lam = (3 * p[0] * p[0] + _A) * pow(2 * p[1], -1, _P) % _P
    else:
        lam = (q[1] - p[1]) * pow(q[0] - p[0], -1, _P) % _P
    x = (lam * lam - p[0] - q[0]) % _P
    return (x, (lam * (p[0] - x) - p[1]) % _P)


def _p256_mul(k: int, pt):
    out = None
    while k > 0:
        if k & 1:
            out = _p256_add(out, pt)
        pt = _p256_add(pt, pt)
        k >>= 1
    return out


def _rfc6979_k(d: int, digest: bytes) -> int:
    """RFC 6979 section 3.2 for HMAC-SHA-256 over P-256 (qlen = hlen = 256)."""
    x = d.to_bytes(32, "big")
    h = (int.from_bytes(digest, "big") % _N).to_bytes(32, "big")
    v, k = b"\x01" * 32, b"\x00" * 32
    k = hmac.new(k, v + b"\x00" + x + h, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    k = hmac.new(k, v + b"\x01" + x + h, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    while True:
        v = hmac.new(k, v, hashlib.sha256).digest()
        cand = int.from_bytes(v, "big")
        if 1 <= cand < _N:
            return cand
        k = hmac.new(k, v + b"\x00", hashlib.sha256).digest()
        v = hmac.new(k, v, hashlib.sha256).digest()


def p256_public(d: int) -> Tuple[int, int]:
    if not 1 <= d < _N:
        raise ValueError("a P-256 private scalar must lie in [1, n-1]")
    return _p256_mul(d, _G)


def p256_sign(d: int, message: bytes) -> bytes:
    """ES256 signature (r || s, 64 bytes) with the RFC 6979 nonce: the same input always gives the same bytes."""
    digest = hashlib.sha256(message).digest()
    e = int.from_bytes(digest, "big")
    k = _rfc6979_k(d, digest)
    while True:
        r = _p256_mul(k, _G)[0] % _N
        s = pow(k, -1, _N) * (e + r * d) % _N
        if r != 0 and s != 0:
            return r.to_bytes(32, "big") + s.to_bytes(32, "big")
        k = k % (_N - 1) + 1     # not reached for a sound hash; keeps the loop total


def p256_verify(public: Tuple[int, int], message: bytes, signature: bytes) -> bool:
    """False for any malformed input; never raises."""
    if len(signature) != 64 or not _on_curve(public):
        return False
    r, s = int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big")
    if not (1 <= r < _N and 1 <= s < _N):
        return False
    e = int.from_bytes(hashlib.sha256(message).digest(), "big")
    w = pow(s, -1, _N)
    point = _p256_add(_p256_mul(e * w % _N, _G), _p256_mul(r * w % _N, public))
    return point is not None and point[0] % _N == r


# ---------------------------------------------------------------- Ed25519 signing (the arithmetic is licensing's)

def ed25519_public_and_sign(seed: bytes):
    """RFC 8032 section 5.1.5-5.1.6: (public key, sign function) from a 32-byte seed."""
    h = hashlib.sha512(seed).digest()
    a = (int.from_bytes(h[:32], "little") & ((1 << 254) - 8)) | (1 << 254)
    pub = _lic._compress(_lic._mul(a, _lic._B))   # noqa: SLF001 - same-package arithmetic

    def sign(msg: bytes) -> bytes:
        r = _lic._h512_int(h[32:], msg) % _lic._L  # noqa: SLF001
        rb = _lic._compress(_lic._mul(r, _lic._B))  # noqa: SLF001
        k = _lic._h512_int(rb, pub, msg) % _lic._L  # noqa: SLF001
        return rb + ((r + k * a) % _lic._L).to_bytes(32, "little")  # noqa: SLF001
    return pub, sign


# ---------------------------------------------------------------- JWK / JWKS (RFC 7517, RFC 7638)

def b64url(raw: bytes) -> str:
    return _lic.b64url_encode(raw)


def _canon(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def jwk_thumbprint(jwk: Mapping[str, str]) -> str:
    """RFC 7638: SHA-256 over the required members in lexicographic order, no whitespace; base64url."""
    if jwk.get("kty") == "OKP":
        members = {"crv": jwk["crv"], "kty": "OKP", "x": jwk["x"]}
    elif jwk.get("kty") == "EC":
        members = {"crv": jwk["crv"], "kty": "EC", "x": jwk["x"], "y": jwk["y"]}
    else:
        raise ValueError("unsupported JWK key type")
    return b64url(hashlib.sha256(_canon(members)).digest())


class Signer:
    """A signing key built from 32 bytes of key material. ``EdDSA``: the Ed25519 seed. ``ES256``: the big-endian
    scalar, which must lie in [1, n-1]."""

    def __init__(self, alg: str, secret: bytes):
        if alg not in ALGS:
            raise ValueError("alg must be one of %s" % (ALGS,))
        if not isinstance(secret, (bytes, bytearray)) or len(secret) != 32:
            raise ValueError("key material must be exactly 32 bytes")
        self.alg = alg
        if alg == "EdDSA":
            pub, self._sign = ed25519_public_and_sign(bytes(secret))
            self.jwk = {"kty": "OKP", "crv": "Ed25519", "x": b64url(pub)}
        else:
            d = int.from_bytes(secret, "big")
            x, y = p256_public(d)
            self._sign = lambda msg: p256_sign(d, msg)
            self.jwk = {"kty": "EC", "crv": "P-256", "x": b64url(x.to_bytes(32, "big")), "y": b64url(y.to_bytes(32, "big"))}
        self.kid = jwk_thumbprint(self.jwk)

    def sign(self, message: bytes) -> bytes:
        return self._sign(message)

    def public_jwk(self) -> Dict[str, str]:
        out = dict(self.jwk)
        out.update({"alg": self.alg, "kid": self.kid, "use": "sig"})
        return out


def export_jwks(signers: Sequence[Signer]) -> str:
    """Deterministic RFC 7517 document: public members only, keys ordered by ``kid``, sorted members, trailing
    newline. The same key pairs always give the same bytes."""
    keys = sorted((s.public_jwk() for s in signers), key=lambda k: k["kid"])
    return json.dumps({"keys": keys}, sort_keys=True, indent=2, ensure_ascii=True) + "\n"


def read_key_file(path: str) -> bytes:
    """32 bytes from a file holding 64 hex characters. WagUnmeasurable when it cannot be read."""
    try:
        with open(path, "r", encoding="ascii") as fh:
            raw = bytes.fromhex(fh.read().strip())
    except (OSError, ValueError, UnicodeDecodeError) as exc:
        raise WagUnmeasurable("key file unreadable (%s)" % type(exc).__name__)
    if len(raw) != 32:
        raise WagUnmeasurable("key file does not hold 32 bytes of hex")
    return raw


def write_key_file(path: str, secret: bytes) -> None:
    """Create ``path`` exclusively, mode 0600; never overwrites."""
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(secret.hex().encode("ascii") + b"\n")


def generate_secret(alg: str) -> bytes:
    while True:
        raw = secrets.token_bytes(32)
        if alg == "EdDSA" or 1 <= int.from_bytes(raw, "big") < _N:
            return raw


def parse_jwks(text: str) -> Dict[str, dict]:
    """kid -> validated public JWK. WagUnmeasurable for anything that is not a usable, non-empty key set (an empty
    set is a keyring that cannot answer, not an empty verdict)."""
    try:
        doc = json.loads(text)
    except ValueError:
        raise WagUnmeasurable("jwks is not JSON")
    keys = doc.get("keys") if isinstance(doc, dict) else None
    if not isinstance(keys, list) or not keys:
        raise WagUnmeasurable("jwks has no keys (0 keys is unmeasurable, not a verdict)")
    ring: Dict[str, dict] = {}
    for jwk in keys:
        if not isinstance(jwk, dict) or any(not isinstance(v, str) for k, v in jwk.items() if k in ("kty", "crv", "x", "y", "kid", "alg", "use")):
            raise WagUnmeasurable("jwks holds a malformed key")
        if any(m in jwk for m in ("d", "p", "q", "dp", "dq", "qi", "k")):
            raise WagUnmeasurable("jwks holds private key members")
        try:
            kid = jwk.get("kid") or jwk_thumbprint(jwk)
        except (KeyError, ValueError):
            raise WagUnmeasurable("jwks holds a key of an unsupported shape")
        if kid in ring:
            raise WagUnmeasurable("jwks repeats a kid")
        ring[kid] = jwk
    return ring


def load_jwks(path: str) -> Dict[str, dict]:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            text = fh.read()
    except (OSError, UnicodeDecodeError) as exc:
        raise WagUnmeasurable("jwks unreadable (%s)" % type(exc).__name__)
    return parse_jwks(text)


# ---------------------------------------------------------------- issue

def issue_wag(signer: Signer, *, iss: str, sub: str, aud, ttl: int = 300, jti: Optional[str] = None,
              now: Optional[float] = None) -> str:
    """One assertion. ``ttl`` seconds in [1, MAX_LIFETIME_S]. Deterministic for a given (key, claims, jti, now)."""
    if not (isinstance(ttl, int) and not isinstance(ttl, bool) and 1 <= ttl <= MAX_LIFETIME_S):
        raise ValueError("ttl must be an integer in [1, %d]" % MAX_LIFETIME_S)
    for name, v in (("iss", iss), ("sub", sub)):
        if not isinstance(v, str) or not v.strip():
            raise ValueError("%s must be a non-empty string" % name)
    if isinstance(aud, str):
        ok_aud = bool(aud.strip())
    else:
        ok_aud = isinstance(aud, list) and aud and all(isinstance(a, str) and a.strip() for a in aud)
    if not ok_aud:
        raise ValueError("aud must be a non-empty string or a list of non-empty strings")
    iat = int(time.time() if now is None else now)
    claims = {"iss": iss, "sub": sub, "aud": aud, "iat": iat, "exp": iat + ttl, "jti": jti or secrets.token_hex(16)}
    header = {"alg": signer.alg, "kid": signer.kid, "typ": "JWT"}
    signing_input = b64url(_canon(header)) + "." + b64url(_canon(claims))
    return signing_input + "." + b64url(signer.sign(signing_input.encode("ascii")))


def assertion_form(token: str) -> str:
    """The RFC 7523 section 2.1 token request body for ``token``."""
    return urlencode({"grant_type": GRANT_TYPE, "assertion": token})


# ---------------------------------------------------------------- verify

@dataclass(frozen=True)
class WagResult:
    ok: bool
    reason: str
    claims: Optional[dict] = None
    kid: Optional[str] = None
    alg: Optional[str] = None
    detail: str = field(default="", compare=False)

    def as_dict(self) -> dict:
        out = {"ok": self.ok, "reason": self.reason}
        if self.ok:
            c = self.claims or {}
            out.update({"iss": c.get("iss"), "sub": c.get("sub"), "aud": c.get("aud"), "kid": self.kid, "alg": self.alg,
                        "jti": c.get("jti"), "exp": c.get("exp")})
        return out


def _bad(reason: str, kid=None, alg=None) -> WagResult:
    return WagResult(False, reason, None, kid, alg)


def _int_like(v) -> bool:
    return (isinstance(v, int) and not isinstance(v, bool)) or (isinstance(v, float) and v.is_integer())


def _public_for(jwk: Mapping[str, str], alg: str):
    """The verification key for ``alg``, or None when the JWK does not match it (wrong type, curve or encoding)."""
    if jwk.get("use", "sig") != "sig" or jwk.get("alg", alg) != alg:
        return None
    if alg == "EdDSA":
        raw = _lic.b64url_decode(jwk.get("x", "")) if jwk.get("kty") == "OKP" and jwk.get("crv") == "Ed25519" else None
        return raw if raw is not None and len(raw) == 32 else None
    if jwk.get("kty") != "EC" or jwk.get("crv") != "P-256":
        return None
    x, y = _lic.b64url_decode(jwk.get("x", "")), _lic.b64url_decode(jwk.get("y", ""))
    if x is None or y is None or len(x) != 32 or len(y) != 32:
        return None
    return int.from_bytes(x, "big"), int.from_bytes(y, "big")


def verify_wag(token: str, keyring: Mapping[str, dict], *, audience: str, trusted_issuers: Sequence[str],
               now: Optional[float] = None) -> WagResult:
    """Verify one assertion against ``keyring`` (kid -> public JWK). Fail closed: ``ok`` is True only when the header,
    the signature and every claim check pass. Never raises on caller-controlled input."""
    if not isinstance(token, str) or not token or len(token) > MAX_TOKEN_CHARS or token.count(".") != 2:
        return _bad("malformed")
    h64, c64, s64 = token.split(".")
    raw_h, raw_c, sig = _lic.b64url_decode(h64), _lic.b64url_decode(c64), _lic.b64url_decode(s64)
    if raw_h is None or raw_c is None or sig is None or not h64 or not c64:
        return _bad("malformed")
    try:
        header, claims = json.loads(raw_h.decode("utf-8")), json.loads(raw_c.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return _bad("malformed")
    if not isinstance(header, dict) or not isinstance(claims, dict):
        return _bad("malformed")
    alg, kid = header.get("alg"), header.get("kid")
    if not isinstance(alg, str) or "crit" in header:
        return _bad("bad_header")
    if alg.lower() == "none":
        return _bad("alg_none")
    if alg not in ALGS:
        return _bad("alg_not_allowed")
    if not isinstance(kid, str) or kid not in keyring:
        return _bad("unknown_kid", kid if isinstance(kid, str) else None, alg)
    public = _public_for(keyring[kid], alg)
    if public is None:
        return _bad("key_mismatch", kid, alg)
    message = (h64 + "." + c64).encode("ascii")
    verified = _lic.ed25519_verify(public, message, sig) if alg == "EdDSA" else p256_verify(public, message, sig)
    if not verified:
        return _bad("bad_signature", kid, alg)
    # The signature holds: only now are the claims read.
    iss, sub, aud, jti = claims.get("iss"), claims.get("sub"), claims.get("aud"), claims.get("jti")
    aud_ok = isinstance(aud, str) and aud or (isinstance(aud, list) and aud and all(isinstance(a, str) for a in aud))
    if (not isinstance(iss, str) or not iss or not isinstance(sub, str) or not sub or not aud_ok
            or not isinstance(jti, str) or not jti or not _int_like(claims.get("exp")) or not _int_like(claims.get("iat"))
            or ("nbf" in claims and not _int_like(claims["nbf"]))):
        return _bad("bad_claims", kid, alg)
    if iss not in trusted_issuers:
        return _bad("unknown_iss", kid, alg)
    t = float(time.time() if now is None else now)
    if claims["exp"] <= t:
        return _bad("expired", kid, alg)
    if claims["iat"] > t + CLOCK_SKEW_S or claims.get("nbf", 0) > t + CLOCK_SKEW_S:
        return _bad("not_yet_valid", kid, alg)
    if claims["exp"] - claims["iat"] > MAX_LIFETIME_S:
        return _bad("lifetime_too_long", kid, alg)
    if audience not in ([aud] if isinstance(aud, str) else aud):
        return _bad("aud_mismatch", kid, alg)
    return WagResult(True, "ok", dict(claims), kid, alg)


def provenance_record(result: WagResult, *, verified_at: Optional[float] = None) -> dict:
    """The provenance a state record can keep for a verified workload: who (``iss`` + ``sub``), under which key
    (``kid``), and when it was checked. Holds no token, no signature and no secret; raises ValueError for a result
    that did not verify (an unverified identity is never recorded as provenance)."""
    if not result.ok or not result.claims:
        raise ValueError("only a verified result has provenance")
    c = result.claims
    return {"schema": PROVENANCE_SCHEMA, "iss": c["iss"], "sub": c["sub"], "kid": result.kid, "alg": result.alg,
            "jti": c["jti"], "verified_at": int(time.time() if verified_at is None else verified_at)}


# ---------------------------------------------------------------- command line (called from incierge.cli)

def _emit(doc: dict) -> None:
    print(json.dumps(doc, sort_keys=True, ensure_ascii=False))


def run_cli(args) -> int:
    """`incierge wag keygen|jwks|issue|verify`. rc 0 pass, 1 fail (a rejected assertion), 2 unmeasurable."""
    import sys

    def unmeasurable(exc: Exception) -> int:
        sys.stderr.write("wag: unmeasurable: %s\n" % exc)
        _emit({"ok": False, "reason": "unmeasurable", "detail": str(exc)})
        return 2

    action = args.action
    try:
        if action == "keygen":
            if not args.key_file:
                raise WagUnmeasurable("--key-file is required")
            secret = generate_secret(args.alg)
            try:
                write_key_file(args.key_file, secret)
            except OSError as exc:
                raise WagUnmeasurable("key file not created (%s)" % type(exc).__name__)
            signer = Signer(args.alg, secret)
            _emit({"ok": True, "alg": args.alg, "kid": signer.kid, "jwk": signer.public_jwk()})
            return 0
        if action in ("jwks", "issue"):
            if not args.key_file:
                raise WagUnmeasurable("--key-file is required")
            signer = Signer(args.alg, read_key_file(args.key_file))
            if action == "jwks":
                sys.stdout.write(export_jwks([signer]))
                return 0
            for name in ("iss", "sub", "aud"):
                if not getattr(args, name):
                    raise WagUnmeasurable("--%s is required" % name)
            token = issue_wag(signer, iss=args.iss, sub=args.sub, aud=args.aud[0] if len(args.aud) == 1 else args.aud,
                              ttl=args.ttl, jti=args.jti)
            print(assertion_form(token) if args.form else token)
            return 0
        # verify
        for name in ("token_file", "jwks", "aud"):
            if not getattr(args, name):
                raise WagUnmeasurable("--%s is required" % name.replace("_", "-"))
        if not args.trusted_iss:
            raise WagUnmeasurable("--trusted-iss is required (at least one trusted issuer)")
        keyring = load_jwks(args.jwks)
        try:
            with open(args.token_file, "r", encoding="utf-8") as fh:
                token = fh.read().strip()
        except (OSError, UnicodeDecodeError) as exc:
            raise WagUnmeasurable("token file unreadable (%s)" % type(exc).__name__)
        res = verify_wag(token, keyring, audience=args.aud[0], trusted_issuers=args.trusted_iss)
        _emit(res.as_dict())
        return 0 if res.ok else 1
    except (WagUnmeasurable, ValueError) as exc:
        return unmeasurable(exc)
