# SPDX-License-Identifier: Apache-2.0
# -*- coding: utf-8 -*-
"""Pure-Python FIPS 204 ML-DSA signature *verification* (ML-DSA-44 / -65 / -87). Zero runtime dependency.

Implements ML-DSA.Verify (FIPS 204 Algorithm 3, pure / "external" interface with a context string) and
ML-DSA.Verify_internal (Algorithm 8, operating on M' directly). Signing and key generation are deliberately absent:
this module can only check signatures, so it cannot leak or mint anything.

Decoding is strict, as FIPS 204 requires:

* exact public-key and signature byte lengths per parameter set;
* ``HintBitUnpack`` (Algorithm 21) rejections: cumulative counts out of range or decreasing, indices not strictly
  increasing inside a row, non-zero padding after the last hint;
* ``||z||_inf < gamma1 - beta`` and ``c_tilde == H(mu || w1Encode(w1'), lambda/4)``.

``verify_detailed`` returns ``(ok, reason)`` with a distinct reason per rejection; ``verify`` returns a bool and
never raises on hostile input. This package imports nothing outside the standard library (the cleanroom test
forbids it); the tests cross-check the pure path against an independent implementation (``cryptography``) when that
is installed.
"""
from __future__ import annotations

import hashlib
from typing import Dict, NamedTuple, Tuple

auto_publish = False   # nothing here publishes or sends anything

Q = 8380417
D = 13
ZETA = 1753
N = 256
_INV256 = pow(256, Q - 2, Q)   # 8347681


class Params(NamedTuple):
    name: str
    k: int
    l: int
    eta: int
    tau: int
    beta: int
    gamma1: int
    gamma2: int
    omega: int
    lam: int          # lambda, collision strength in bits
    pk_len: int
    sig_len: int


PARAMS: Dict[str, Params] = {
    "ml-dsa-44": Params("ml-dsa-44", 4, 4, 2, 39, 78, 1 << 17, (Q - 1) // 88, 80, 128, 1312, 2420),
    "ml-dsa-65": Params("ml-dsa-65", 6, 5, 4, 49, 196, 1 << 19, (Q - 1) // 32, 55, 192, 1952, 3309),
    "ml-dsa-87": Params("ml-dsa-87", 8, 7, 2, 60, 120, 1 << 19, (Q - 1) // 32, 75, 256, 2592, 4627),
}

REASONS = (
    "ok", "unknown_parameter_set", "bad_input_type", "bad_public_key_length", "bad_signature_length",
    "context_too_long", "malformed_hint", "z_norm_bound", "c_tilde_mismatch",
)


# ---------------------------------------------------------------- NTT

def _bitrev8(x: int) -> int:
    return int(format(x, "08b")[::-1], 2)


_ZETAS = [pow(ZETA, _bitrev8(i), Q) for i in range(N)]


def _ntt(a: list) -> list:
    w = list(a)
    m, ln = 0, 128
    while ln >= 1:
        for start in range(0, N, 2 * ln):
            m += 1
            z = _ZETAS[m]
            for j in range(start, start + ln):
                t = z * w[j + ln] % Q
                w[j + ln] = (w[j] - t) % Q
                w[j] = (w[j] + t) % Q
        ln >>= 1
    return w


def _inv_ntt(a: list) -> list:
    w = list(a)
    m, ln = N, 1
    while ln < N:
        for start in range(0, N, 2 * ln):
            m -= 1
            z = -_ZETAS[m] % Q
            for j in range(start, start + ln):
                t = w[j]
                w[j] = (t + w[j + ln]) % Q
                w[j + ln] = z * (t - w[j + ln]) % Q
        ln <<= 1
    return [x * _INV256 % Q for x in w]


# ---------------------------------------------------------------- sampling and bit unpacking

def _rej_ntt_poly(rho: bytes, s: int, r: int) -> list:
    xof = hashlib.shake_128(rho + bytes((s, r)))
    n_bytes = 840
    while True:
        buf = xof.digest(n_bytes)
        out = []
        for i in range(0, len(buf) - 2, 3):
            c = buf[i] | (buf[i + 1] << 8) | ((buf[i + 2] & 0x7F) << 16)
            if c < Q:
                out.append(c)
                if len(out) == N:
                    return out
        n_bytes *= 2   # (practically unreachable) squeeze more; SHAKE output is a prefix-stable stream


def _expand_a(rho: bytes, k: int, l: int) -> list:
    return [[_rej_ntt_poly(rho, s, r) for s in range(l)] for r in range(k)]


def _sample_in_ball(seed: bytes, tau: int) -> list:
    buf = hashlib.shake_256(seed).digest(8 + 1024)
    signs = int.from_bytes(buf[:8], "little")
    pos = 8
    c = [0] * N
    for i in range(N - tau, N):
        while True:
            j = buf[pos]
            pos += 1
            if j <= i:
                break
        c[i] = c[j]
        c[j] = 1 - 2 * ((signs >> (i - (N - tau))) & 1)
    return c


def _unpack_bits(data: bytes, bits: int) -> list:
    """Little-endian bit-packed unsigned integers, `bits` each, N of them."""
    acc = int.from_bytes(data, "little")
    mask = (1 << bits) - 1
    return [(acc >> (bits * i)) & mask for i in range(N)]


def _pack_bits(values: list, bits: int) -> bytes:
    acc = 0
    for i, v in enumerate(values):
        acc |= v << (bits * i)
    return acc.to_bytes(32 * bits, "little")


def _hint_unpack(y: bytes, k: int, omega: int):
    """FIPS 204 Algorithm 21. Returns a list of k hint position-lists, or None for a malformed encoding."""
    hints = [[0] * N for _ in range(k)]
    index = 0
    for i in range(k):
        end = y[omega + i]
        if end < index or end > omega:
            return None
        first = index
        while index < end:
            if index > first and y[index - 1] >= y[index]:
                return None
            hints[i][y[index]] = 1
            index += 1
    for i in range(index, omega):
        if y[i] != 0:
            return None
    return hints


# ---------------------------------------------------------------- rounding

def _decompose(r: int, g2: int):
    r0 = r % (2 * g2)
    if r0 > g2:
        r0 -= 2 * g2
    if r - r0 == Q - 1:
        return 0, r0 - 1
    return (r - r0) // (2 * g2), r0


def _use_hint(h: int, r: int, g2: int) -> int:
    m = (Q - 1) // (2 * g2)
    r1, r0 = _decompose(r, g2)
    if h == 1:
        return (r1 + 1) % m if r0 > 0 else (r1 - 1) % m
    return r1


# ---------------------------------------------------------------- verification

def _xof_h(data: bytes, n: int) -> bytes:
    return hashlib.shake_256(data).digest(n)


def verify_internal_detailed(params_name: str, public_key: bytes, m_prime: bytes, signature: bytes) -> Tuple[bool, str]:
    """ML-DSA.Verify_internal (FIPS 204 Algorithm 8) on the already-formed message M'. Never raises."""
    p = PARAMS.get(params_name) if isinstance(params_name, str) else None
    if p is None:
        return False, "unknown_parameter_set"
    if not isinstance(public_key, (bytes, bytearray)) or not isinstance(m_prime, (bytes, bytearray)) \
            or not isinstance(signature, (bytes, bytearray)):
        return False, "bad_input_type"
    public_key, m_prime, signature = bytes(public_key), bytes(m_prime), bytes(signature)
    if len(public_key) != p.pk_len:
        return False, "bad_public_key_length"
    if len(signature) != p.sig_len:
        return False, "bad_signature_length"
    k, l = p.k, p.l
    # pkDecode
    rho = public_key[:32]
    t1 = [_unpack_bits(public_key[32 + 320 * i:32 + 320 * (i + 1)], 10) for i in range(k)]
    # sigDecode
    ct_len = p.lam // 4
    c_tilde = signature[:ct_len]
    z_bits = 18 if p.gamma1 == 1 << 17 else 20
    z_len = 32 * z_bits
    off = ct_len
    z = []
    for i in range(l):
        raw = _unpack_bits(signature[off:off + z_len], z_bits)
        z.append([p.gamma1 - v for v in raw])
        off += z_len
    h = _hint_unpack(signature[off:], k, p.omega)
    if h is None:
        return False, "malformed_hint"
    if max(abs(c) for poly in z for c in poly) >= p.gamma1 - p.beta:
        return False, "z_norm_bound"
    # w'_approx = invNTT(A o NTT(z) - NTT(c) o NTT(t1 * 2^d))
    a_hat = _expand_a(rho, k, l)
    tr = _xof_h(public_key, 64)
    mu = _xof_h(tr + m_prime, 64)
    c_hat = _ntt([x % Q for x in _sample_in_ball(c_tilde, p.tau)])
    z_hat = [_ntt([x % Q for x in poly]) for poly in z]
    w1_bytes = bytearray()
    g2 = p.gamma2
    w1_bits = 6 if g2 == (Q - 1) // 88 else 4
    for i in range(k):
        row = a_hat[i]
        acc = [0] * N
        for j in range(l):
            aj, zj = row[j], z_hat[j]
            acc = [(x + a * b) % Q for x, a, b in zip(acc, aj, zj)]
        t1_hat = _ntt([(x << D) % Q for x in t1[i]])
        acc = [(x - c * t) % Q for x, c, t in zip(acc, c_hat, t1_hat)]
        w = _inv_ntt(acc)
        w1 = [_use_hint(hh, r, g2) for hh, r in zip(h[i], w)]
        w1_bytes += _pack_bits(w1, w1_bits)
    c_tilde2 = _xof_h(mu + bytes(w1_bytes), ct_len)
    if c_tilde2 != c_tilde:
        return False, "c_tilde_mismatch"
    return True, "ok"


def verify_internal(params_name: str, public_key: bytes, m_prime: bytes, signature: bytes) -> bool:
    return verify_internal_detailed(params_name, public_key, m_prime, signature)[0]


def format_message(message: bytes, ctx: bytes = b"") -> bytes:
    """M' = 0x00 || len(ctx) || ctx || M  (pure ML-DSA, FIPS 204 Algorithm 3 step 10; no pre-hash)."""
    return b"\x00" + bytes((len(ctx),)) + ctx + message


def verify_detailed(params_name: str, public_key: bytes, message: bytes, signature: bytes,
                    ctx: bytes = b"") -> Tuple[bool, str]:
    """ML-DSA.Verify (FIPS 204 Algorithm 3), pure path. ctx longer than 255 bytes is rejected. Never raises."""
    if not isinstance(ctx, (bytes, bytearray)) or not isinstance(message, (bytes, bytearray)):
        return False, "bad_input_type"
    if len(ctx) > 255:
        return False, "context_too_long"
    return verify_internal_detailed(params_name, public_key, format_message(bytes(message), bytes(ctx)), signature)


def verify(params_name: str, public_key: bytes, message: bytes, signature: bytes, ctx: bytes = b"") -> bool:
    """Bool verification (ML-DSA.Verify, pure path). False for any malformed input; never raises. There is no
    optional-backend shortcut in this package: tests cross-check it against an independent implementation."""
    return verify_detailed(params_name, public_key, message, signature, ctx)[0]
