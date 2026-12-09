# SPDX-License-Identifier: Apache-2.0
# -*- coding: utf-8 -*-
"""Pure-Python FIPS 204 ML-DSA key derivation and signing from a 32-byte seed (ML-DSA-44 / -65 / -87). Zero dependency.

This is the signing counterpart of :mod:`incierge.mldsa` (which only verifies). It exists so that ``incierge
blind-check sign`` can issue a hybrid receipt without any third-party package. It is slow (seconds, pure Python
integer arithmetic) and is meant for issuing a handful of receipts, not for bulk signing.

Implemented: ML-DSA.KeyGen_internal (FIPS 204 Algorithm 6, from the 32-byte seed xi) and ML-DSA.Sign (Algorithm 2,
pure interface with a context string; ``rnd`` defaults to 32 fresh random bytes, the hedged variant; pass
``b"\\x00" * 32`` for the deterministic variant). The tests check the public key against, and the signature with,
the independent verifier in :mod:`incierge.mldsa` and (when installed) the ``cryptography`` package.
"""
from __future__ import annotations

import hashlib
import os
from typing import List, Tuple

from . import mldsa
from .mldsa import D, N, Q, PARAMS, _decompose, _inv_ntt, _ntt, _pack_bits, _rej_ntt_poly, _sample_in_ball

auto_publish = False   # nothing here publishes or sends anything

_MAX_ATTEMPTS = 1000   # the expected number of rejection rounds is below 10; this keeps the loop total


def _h(data: bytes, n: int) -> bytes:
    return hashlib.shake_256(data).digest(n)


def _centered(x: int) -> int:
    x %= Q
    return x - Q if x > Q // 2 else x


def _expand_a(rho: bytes, k: int, l: int) -> List[List[List[int]]]:
    return [[_rej_ntt_poly(rho, s, r) for s in range(l)] for r in range(k)]


def _bounded_poly(seed: bytes, eta: int) -> List[int]:
    """FIPS 204 Algorithm 31 RejBoundedPoly."""
    xof = hashlib.shake_256(seed)
    n_bytes = 272
    while True:
        buf = xof.digest(n_bytes)
        out: List[int] = []
        for byte in buf:
            for z in (byte & 15, byte >> 4):
                if eta == 2 and z < 15:
                    out.append(2 - z % 5)
                elif eta == 4 and z < 9:
                    out.append(4 - z)
                if len(out) == N:
                    return out
        n_bytes *= 2


def _mat_vec(a_hat, v_hat, k: int, l: int) -> List[List[int]]:
    out = []
    for i in range(k):
        acc = [0] * N
        for j in range(l):
            acc = [(x + p * q) % Q for x, p, q in zip(acc, a_hat[i][j], v_hat[j])]
        out.append(acc)
    return out


def keygen(params_name: str, seed: bytes) -> Tuple[bytes, dict]:
    """(public_key, secret) from a 32-byte seed; ``secret`` is the expanded signing state used by :func:`sign`."""
    p = PARAMS[params_name]
    if not isinstance(seed, (bytes, bytearray)) or len(seed) != 32:
        raise ValueError("the ML-DSA seed must be exactly 32 bytes")
    k, l = p.k, p.l
    expanded = _h(bytes(seed) + bytes((k, l)), 128)
    rho, rho_prime, key = expanded[:32], expanded[32:96], expanded[96:]
    a_hat = _expand_a(rho, k, l)
    s1 = [_bounded_poly(rho_prime + r.to_bytes(2, "little"), p.eta) for r in range(l)]
    s2 = [_bounded_poly(rho_prime + (r + l).to_bytes(2, "little"), p.eta) for r in range(k)]
    s1_hat = [_ntt([x % Q for x in poly]) for poly in s1]
    t = []
    for acc, e in zip(_mat_vec(a_hat, s1_hat, k, l), s2):
        poly = _inv_ntt(acc)
        t.append([(x + y) % Q for x, y in zip(poly, e)])
    t1, t0 = [], []
    for poly in t:
        hi, lo = [], []
        for r in poly:
            r0 = r % (1 << D)
            if r0 > (1 << (D - 1)):
                r0 -= 1 << D
            hi.append((r - r0) >> D)
            lo.append(r0)
        t1.append(hi)
        t0.append(lo)
    public_key = rho + b"".join(_pack_bits(poly, 10) for poly in t1)
    secret = {"params": params_name, "rho": rho, "key": key, "tr": _h(public_key, 64), "s1": s1, "s2": s2, "t0": t0}
    return public_key, secret


def _expand_mask(rho2: bytes, kappa: int, l: int, gamma1: int) -> List[List[int]]:
    bits = 18 if gamma1 == 1 << 17 else 20
    out = []
    for r in range(l):
        raw = _h(rho2 + (kappa + r).to_bytes(2, "little"), 32 * bits)
        acc = int.from_bytes(raw, "little")
        mask = (1 << bits) - 1
        out.append([gamma1 - ((acc >> (bits * i)) & mask) for i in range(N)])
    return out


def sign(secret: dict, message: bytes, ctx: bytes = b"", rnd: bytes = b"") -> bytes:
    """ML-DSA.Sign (pure interface). ``rnd`` empty means 32 fresh random bytes."""
    if len(ctx) > 255:
        raise ValueError("the ML-DSA context string is at most 255 bytes")
    rnd = rnd or os.urandom(32)
    if len(rnd) != 32:
        raise ValueError("rnd must be 32 bytes")
    p = PARAMS[secret["params"]]
    k, l, g1, g2 = p.k, p.l, p.gamma1, p.gamma2
    a_hat = _expand_a(secret["rho"], k, l)
    s1_hat = [_ntt([x % Q for x in poly]) for poly in secret["s1"]]
    s2_hat = [_ntt([x % Q for x in poly]) for poly in secret["s2"]]
    t0_hat = [_ntt([x % Q for x in poly]) for poly in secret["t0"]]
    mu = _h(secret["tr"] + mldsa.format_message(bytes(message), bytes(ctx)), 64)
    rho2 = _h(secret["key"] + rnd + mu, 64)
    w1_bits = 6 if g2 == (Q - 1) // 88 else 4
    z_bits = 18 if g1 == 1 << 17 else 20
    kappa = 0
    for _ in range(_MAX_ATTEMPTS):
        y = _expand_mask(rho2, kappa, l, g1)
        kappa += l
        w = [_inv_ntt(acc) for acc in _mat_vec(a_hat, [_ntt([x % Q for x in poly]) for poly in y], k, l)]
        w1 = [[_decompose(r, g2)[0] for r in poly] for poly in w]
        w1_bytes = b"".join(_pack_bits(poly, w1_bits) for poly in w1)
        c_tilde = _h(mu + w1_bytes, p.lam // 4)
        c_hat = _ntt([x % Q for x in _sample_in_ball(c_tilde, p.tau)])
        cs1 = [_inv_ntt([c * s % Q for c, s in zip(c_hat, s_hat)]) for s_hat in s1_hat]
        cs2 = [_inv_ntt([c * s % Q for c, s in zip(c_hat, s_hat)]) for s_hat in s2_hat]
        z = [[_centered(a + b) for a, b in zip(yp, cp)] for yp, cp in zip(y, cs1)]
        if max(abs(v) for poly in z for v in poly) >= g1 - p.beta:
            continue
        w_minus = [[(a - b) % Q for a, b in zip(wp, cp)] for wp, cp in zip(w, cs2)]
        if max(abs(_decompose(r, g2)[1]) for poly in w_minus for r in poly) >= g2 - p.beta:
            continue
        ct0 = [[_centered(v) for v in _inv_ntt([c * s % Q for c, s in zip(c_hat, s_hat)])] for s_hat in t0_hat]
        if max(abs(v) for poly in ct0 for v in poly) >= g2:
            continue
        # MakeHint(-ct0, w - cs2 + ct0): r = w - cs2 + ct0, z = -ct0
        hints = []
        for wp, cp in zip(w_minus, ct0):
            row = []
            for r, v in zip(wp, cp):
                r_full = (r + v) % Q
                row.append(1 if _decompose(r_full, g2)[0] != _decompose((r_full - v) % Q, g2)[0] else 0)
            hints.append(row)
        if sum(sum(row) for row in hints) > p.omega:
            continue
        hint_bytes = bytearray(p.omega + k)
        index = 0
        for i, row in enumerate(hints):
            for j, bit in enumerate(row):
                if bit:
                    hint_bytes[index] = j
                    index += 1
            hint_bytes[p.omega + i] = index
        z_bytes = b"".join(_pack_bits([g1 - v for v in poly], z_bits) for poly in z)
        return c_tilde + z_bytes + bytes(hint_bytes)
    raise RuntimeError("ML-DSA signing did not converge")   # unreachable for any sound key
