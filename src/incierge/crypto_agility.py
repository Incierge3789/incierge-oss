# SPDX-License-Identifier: Apache-2.0
# -*- coding: utf-8 -*-
"""Algorithm-agile signature verification with hybrid (post-quantum + classical) composites. Zero dependency.

A registry maps an algorithm id to exact public-key / signature lengths and a verify function. Composite ids
verify as a strict AND over their components; every failure is a distinct reason code and nothing raises on
hostile input (the result object carries ``ok=False`` and a ``reason``).

Registered ids and sizes (bytes)::

    ed25519               pk 32    sig 64
    ml-dsa-44 / -65 / -87 pk 1312 / 1952 / 2592    sig 2420 / 3309 / 4627
    ml-dsa-44+ed25519     pk 1344           sig 2484
    ml-dsa-65+ed25519     pk 1984           sig 3373
    ml-dsa-87+ed25519     pk 2624           sig 4691

Composite encodings are fixed-length concatenations, post-quantum component first: ``pk = pq_pk || ed_pk`` and
``sig = pq_sig || ed_sig``. Callers may instead pass a ``{component_id: bytes}`` mapping for the key and/or the
signature; a missing entry is then reported as ``missing_component_key`` / ``missing_component_signature``.

Signed message layout (domain separation). For a composite id ``A`` and application message ``M`` BOTH components
sign the same bytes::

    M_A = b"INCIERGE-HYBRID-SIG-V1\\x00" || u8(len(A)) || A_ascii || u32be(len(M)) || M

and the ML-DSA component additionally uses ``ctx = A_ascii`` (FIPS 204 context string). Consequences: the Ed25519
component signature is over ``M_A``, so it does not verify as a standalone ``ed25519`` signature over ``M``; the
ML-DSA component signature carries ctx ``A``, so it does not verify as a standalone ``ml-dsa-*`` signature
(which uses an empty ctx over ``M``); and a signature for one composite id fails under another id because the
id is inside ``M_A`` (and in ctx). Standalone (non-composite) ids sign the raw message ``M`` unchanged, which keeps
every pre-existing Ed25519 token valid.

Downgrade policy: ``key_alg`` is the algorithm the verifier's key entry is registered for. If it is a composite
and the presented ``alg`` is anything else (including one of its own components), the result is
``policy_downgrade``. ``require_hybrid=True`` rejects every non-composite ``alg`` with ``policy_downgrade``.

``verify`` computes every component verdict before combining them (reported in ``VerifyResult.components``) so
a test can show which component caused a rejection and that the AND, not a single component, decides.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, Dict, Mapping, Optional, Tuple, Union

from . import mldsa

auto_publish = False   # nothing here publishes or sends anything

DOMAIN_TAG = b"INCIERGE-HYBRID-SIG-V1\x00"

REASONS = (
    "ok", "unknown_algorithm", "bad_input_type", "missing_component_signature", "missing_component_key",
    "wrong_key_length", "wrong_signature_length", "component_signature_invalid", "policy_downgrade",
    "alg_mismatch", "malformed_signature_container",
)

BytesOrMap = Union[bytes, Mapping[str, bytes]]


@dataclass(frozen=True)
class VerifyResult:
    ok: bool
    reason: str
    alg: str = ""
    components: Dict[str, Optional[bool]] = field(default_factory=dict, compare=False)
    detail: str = field(default="", compare=False)


@dataclass(frozen=True)
class AlgSpec:
    alg_id: str
    pk_len: int
    sig_len: int
    components: Tuple[str, ...] = ()     # empty for a leaf algorithm

    @property
    def is_composite(self) -> bool:
        return bool(self.components)


def _ed25519_verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    from .licensing import ed25519_verify      # lazy: licensing imports this module
    return ed25519_verify(public_key, message, signature)


def _mldsa_leaf(name: str) -> Callable[[bytes, bytes, bytes, bytes], bool]:
    def run(public_key: bytes, message: bytes, signature: bytes, ctx: bytes) -> bool:
        return mldsa.verify(name, public_key, message, signature, ctx)
    return run


def _ed_leaf(public_key: bytes, message: bytes, signature: bytes, ctx: bytes) -> bool:
    return _ed25519_verify(public_key, message, signature)    # Ed25519 here has no context parameter


_LEAF_VERIFY: Dict[str, Callable[[bytes, bytes, bytes, bytes], bool]] = {
    "ed25519": _ed_leaf,
    "ml-dsa-44": _mldsa_leaf("ml-dsa-44"),
    "ml-dsa-65": _mldsa_leaf("ml-dsa-65"),
    "ml-dsa-87": _mldsa_leaf("ml-dsa-87"),
}

REGISTRY: Dict[str, AlgSpec] = {"ed25519": AlgSpec("ed25519", 32, 64)}
for _n, _p in mldsa.PARAMS.items():
    REGISTRY[_n] = AlgSpec(_n, _p.pk_len, _p.sig_len)
    REGISTRY[f"{_n}+ed25519"] = AlgSpec(f"{_n}+ed25519", _p.pk_len + 32, _p.sig_len + 64, (_n, "ed25519"))


def is_composite(alg: str) -> bool:
    spec = REGISTRY.get(alg) if isinstance(alg, str) else None
    return bool(spec and spec.is_composite)


def hybrid_message(alg: str, message: bytes) -> bytes:
    """M_A for composite id `alg` (layout in the module docstring)."""
    a = alg.encode("ascii")
    return DOMAIN_TAG + bytes((len(a),)) + a + len(message).to_bytes(4, "big") + message


def split_composite(alg: str, blob: bytes, *, what: str) -> Dict[str, bytes]:
    """Split a fixed-length concatenation into {component_id: bytes}. Caller has checked the total length."""
    spec = REGISTRY[alg]
    out: Dict[str, bytes] = {}
    off = 0
    for comp in spec.components:
        n = getattr(REGISTRY[comp], "pk_len" if what == "key" else "sig_len")
        out[comp] = blob[off:off + n]
        off += n
    return out


def join_composite(alg: str, parts: Mapping[str, bytes]) -> bytes:
    return b"".join(parts[c] for c in REGISTRY[alg].components)


# ---- length-prefixed signature container (used by the license token, usable elsewhere) -------------------------

def pack_signature_container(alg: str, parts: Mapping[str, bytes]) -> bytes:
    """For each component in registry order: u16be(len) || bytes. A zero length means "component absent"."""
    out = bytearray()
    for comp in REGISTRY[alg].components:
        blob = parts.get(comp, b"")
        out += len(blob).to_bytes(2, "big") + blob
    return bytes(out)


def parse_signature_container(alg: str, raw: bytes) -> Optional[Dict[str, bytes]]:
    """Strict inverse of pack_signature_container. None if truncated, or if trailing bytes remain. Empty components
    are returned as b"" (the verifier then reports missing_component_signature)."""
    spec = REGISTRY.get(alg)
    if spec is None or not spec.is_composite or not isinstance(raw, (bytes, bytearray)):
        return None
    out: Dict[str, bytes] = {}
    off = 0
    for comp in spec.components:
        if off + 2 > len(raw):
            return None
        n = int.from_bytes(raw[off:off + 2], "big")
        off += 2
        if off + n > len(raw):
            return None
        out[comp] = bytes(raw[off:off + n])
        off += n
    return out if off == len(raw) else None


# ---- verification ---------------------------------------------------------------------------------------------

def _fail(reason: str, alg: str = "", components=None, detail: str = "") -> VerifyResult:
    return VerifyResult(False, reason, alg, dict(components or {}), detail)


def verify(alg: str, public_key: BytesOrMap, message: bytes, signature: BytesOrMap, *,
           key_alg: Optional[str] = None, require_hybrid: bool = False) -> VerifyResult:
    """Verify `signature` over `message` under `alg`. Never raises. See the module docstring for the policy rules."""
    try:
        return _verify(alg, public_key, message, signature, key_alg, require_hybrid)
    except Exception as exc:    # noqa: BLE001 - last-resort fail-closed guard; the reason names the failure
        return _fail("bad_input_type", alg if isinstance(alg, str) else "", detail=f"internal error {type(exc).__name__}")


def _is_bytes(x) -> bool:
    return isinstance(x, (bytes, bytearray))


def check_policy(alg: str, key_alg: Optional[str] = None, require_hybrid: bool = False) -> Optional[VerifyResult]:
    """None when `alg` is acceptable for a key registered as `key_alg`; otherwise the failing result. A composite key
    presented with any non-composite alg is ``policy_downgrade``; any other disagreement is ``alg_mismatch``."""
    spec = REGISTRY.get(alg) if isinstance(alg, str) else None
    if spec is None:
        return _fail("unknown_algorithm", alg if isinstance(alg, str) else "", detail="algorithm id is not registered")
    if key_alg is not None:
        kspec = REGISTRY.get(key_alg) if isinstance(key_alg, str) else None
        if kspec is None:
            return _fail("unknown_algorithm", alg, detail="the key entry names an unregistered algorithm")
        if key_alg != alg:
            if kspec.is_composite and not spec.is_composite:
                return _fail("policy_downgrade", alg, detail=f"key requires {key_alg}; got non-composite {alg}")
            return _fail("alg_mismatch", alg, detail=f"key is registered for {key_alg}, presented {alg}")
    if require_hybrid and not spec.is_composite:
        return _fail("policy_downgrade", alg, detail="policy requires a composite algorithm")
    return None


def _verify(alg, public_key, message, signature, key_alg, require_hybrid) -> VerifyResult:
    if not isinstance(alg, str) or not _is_bytes(message):
        return _fail("bad_input_type", "", detail="alg must be str and message bytes")
    spec = REGISTRY.get(alg)
    if spec is None:
        return _fail("unknown_algorithm", alg, detail="algorithm id is not registered")
    bad = check_policy(alg, key_alg, require_hybrid)
    if bad is not None:
        return bad
    message = bytes(message)
    if not spec.is_composite:
        if not _is_bytes(public_key) or not _is_bytes(signature):
            return _fail("bad_input_type", alg, detail="leaf algorithms take bytes for key and signature")
        if len(public_key) != spec.pk_len:
            return _fail("wrong_key_length", alg, detail=f"expected {spec.pk_len}, got {len(public_key)}")
        if len(signature) != spec.sig_len:
            return _fail("wrong_signature_length", alg, detail=f"expected {spec.sig_len}, got {len(signature)}")
        good = _LEAF_VERIFY[alg](bytes(public_key), message, bytes(signature), b"")
        comps = {alg: good}
        return VerifyResult(True, "ok", alg, comps) if good else _fail("component_signature_invalid", alg, comps)
    # composite: resolve keys and signatures per component first (no crypto until everything is structurally valid)
    keys = _resolve(alg, public_key, "key")
    if isinstance(keys, VerifyResult):
        return keys
    sigs = _resolve(alg, signature, "signature")
    if isinstance(sigs, VerifyResult):
        return sigs
    signed = hybrid_message(alg, message)
    ctx = alg.encode("ascii")
    comps: Dict[str, Optional[bool]] = {}
    for comp in spec.components:        # every component is evaluated: no short-circuit, verdicts are reported
        comps[comp] = _LEAF_VERIFY[comp](keys[comp], signed, sigs[comp], ctx)
    if all(comps.values()):
        return VerifyResult(True, "ok", alg, comps)
    bad = [c for c, v in comps.items() if not v]
    return _fail("component_signature_invalid", alg, comps, detail="failed: " + ",".join(bad))


def _resolve(alg: str, value: BytesOrMap, what: str):
    """Return {component: bytes} with exact lengths, or a failing VerifyResult."""
    spec = REGISTRY[alg]
    miss = "missing_component_key" if what == "key" else "missing_component_signature"
    wrong = "wrong_key_length" if what == "key" else "wrong_signature_length"
    attr = "pk_len" if what == "key" else "sig_len"
    if isinstance(value, Mapping):
        parts: Dict[str, bytes] = {}
        for comp in spec.components:
            v = value.get(comp)
            if v is None or (_is_bytes(v) and len(v) == 0):
                return _fail(miss, alg, detail=f"no {what} for component {comp}")
            if not _is_bytes(v):
                return _fail("bad_input_type", alg, detail=f"{what} for {comp} is not bytes")
            if len(v) != getattr(REGISTRY[comp], attr):
                return _fail(wrong, alg, detail=f"{comp} expected {getattr(REGISTRY[comp], attr)}, got {len(v)}")
            parts[comp] = bytes(v)
        extra = set(value) - set(spec.components)
        if extra:
            return _fail("unknown_algorithm", alg, detail="unexpected component(s): " + ",".join(sorted(map(str, extra))))
        return parts
    if not _is_bytes(value):
        return _fail("bad_input_type", alg, detail=f"{what} must be bytes or a component mapping")
    if len(value) != getattr(spec, attr):
        return _fail(wrong, alg, detail=f"expected {getattr(spec, attr)}, got {len(value)}")
    return split_composite(alg, bytes(value), what=what)
