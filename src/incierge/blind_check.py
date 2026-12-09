# SPDX-License-Identifier: Apache-2.0
# -*- coding: utf-8 -*-
"""Blind Diff Check: verify a change without the implementing agent's conversation. Standard library only, offline.

``pack`` builds a canonical blind verification packet holding ONLY the ``git diff base..head`` bytes, the decomposed
acceptance items ({id, kind, text}) and the probe results ({id | command, rc}). Commit messages, authorship and any
free-text rationale never enter it: unknown keys are dropped and named in the report. The verdict is computed from
the packet alone, deterministically (:func:`compute_verdict`).

``sign`` issues a signed receipt (an Attested Receipt): packet digest + verdict + provenance (``iss`` / ``sub`` /
``kid`` of a workload assertion verified locally with :mod:`incierge.wag`) + a hybrid ML-DSA + Ed25519 signature
(:mod:`incierge.crypto_agility`; valid only if both halves verify). The assertion itself is not stored.

``verify`` is fully offline: it recomputes the packet digest, re-derives the verdict from the packet, checks both
signature halves and (given a trusted JWKS) the provenance.

Exit contract: 0 = pass, 1 = fail (tampered, mismatched, verdict fail, one signature half bad), 2 = unmeasurable
(unreadable or empty input, 0 acceptance items, an unrunnable probe; never read as a pass).
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import re
import subprocess
import sys
from typing import Any, Dict, List, Optional, Sequence, Tuple

from . import crypto_agility as _ca
from . import mldsa_sign as _mldsa_sign
from . import wag as _wag

auto_publish = False   # nothing here publishes or sends anything

PACKET_SCHEMA = "incierge.blind_packet.v1"
RECEIPT_SCHEMA = "incierge.blind_receipt.v1"
KEY_SCHEMA = "incierge.blind_key.v1"
PUB_SCHEMA = "incierge.blind_pub.v1"
AUDIENCE = "incierge-blind-check"      # the audience a workload assertion carries for this check
DEFAULT_ALG = "ml-dsa-65+ed25519"
ITEM_KEYS = ("id", "kind", "text")
PROBE_KEYS = ("id", "command", "rc")
MAX_DIFF_BYTES = 8 * 1024 * 1024
MAX_ITEMS = 1000
MAX_PROBES = 5000
MAX_TEXT = 4000
MAX_ID = 200
VERDICTS = ("pass", "fail", "unmeasurable")
_RC = {"pass": 0, "fail": 1, "unmeasurable": 2}
REASONS = (
    "ok", "input_unreadable", "empty_diff", "no_items", "probe_failed", "probe_unmeasurable", "uncovered_item",
    "receipt_malformed", "packet_malformed", "packet_digest_mismatch", "verdict_mismatch", "bad_signature", "key_mismatch",
    "provenance_untrusted", "verdict_fail", "verdict_unmeasurable", "wag_rejected", "missing_argument",
)
_HEX = re.compile(r"^[0-9a-f]+$")


class BlindUnmeasurable(Exception):
    """An input is unreadable, empty or malformed: the check did not run (CLI rc 2), never a pass."""


# ---------------------------------------------------------------- canonical form and digest

def canonical(obj: Any) -> bytes:
    """Sorted keys, no whitespace, UTF-8."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256_hex(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


# ---------------------------------------------------------------- packet

def _read_json(path: str, what: str) -> Any:
    try:
        with open(path, "rb") as fh:
            raw = fh.read()
    except OSError as exc:
        raise BlindUnmeasurable("%s unreadable (%s)" % (what, type(exc).__name__))
    if not raw.strip():
        raise BlindUnmeasurable("%s is empty" % what)
    try:
        return json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise BlindUnmeasurable("%s is not JSON" % what)


def _bounded_str(v: Any, limit: int) -> bool:
    return isinstance(v, str) and 0 < len(v) <= limit


def clean_items(raw: Any) -> Tuple[List[dict], List[str]]:
    """(items, dropped_keys). Accepts a list of objects or ``{"items": [...]}``. Keeps id (required), text (required)
    and kind (optional); every other key is dropped and reported. Malformed entries raise BlindUnmeasurable."""
    if isinstance(raw, dict) and isinstance(raw.get("items"), list):
        raw = raw["items"]
    if not isinstance(raw, list):
        raise BlindUnmeasurable("acceptance items must be a JSON list of objects")
    if len(raw) > MAX_ITEMS:
        raise BlindUnmeasurable("more than %d acceptance items" % MAX_ITEMS)
    out: List[dict] = []
    dropped = set()
    seen = set()
    for entry in raw:
        if not isinstance(entry, dict) or not _bounded_str(entry.get("id"), MAX_ID) or not _bounded_str(entry.get("text"), MAX_TEXT):
            raise BlindUnmeasurable("each acceptance item needs a non-empty string id and text")
        if entry["id"] in seen:
            raise BlindUnmeasurable("acceptance item ids must be unique")
        seen.add(entry["id"])
        item = {"id": entry["id"], "text": entry["text"]}
        if "kind" in entry:
            if not _bounded_str(entry["kind"], MAX_ID):
                raise BlindUnmeasurable("an acceptance item kind must be a non-empty string")
            item["kind"] = entry["kind"]
        dropped.update("items." + str(k)[:40] for k in entry if k not in ITEM_KEYS)
        out.append(item)
    out.sort(key=lambda i: i["id"])
    return out, sorted(dropped)


def clean_probes(raw: Any) -> Tuple[List[dict], List[str]]:
    """(probes, dropped_keys). Accepts a list or ``{"results": [...]}`` / ``{"probes": [...]}``. Keeps id, command and rc
    (rc must be 0, 1 or 2); an entry names an id or a command."""
    if isinstance(raw, dict):
        for key in ("results", "probes"):
            if isinstance(raw.get(key), list):
                raw = raw[key]
                break
    if not isinstance(raw, list):
        raise BlindUnmeasurable("probe results must be a JSON list of objects")
    if len(raw) > MAX_PROBES:
        raise BlindUnmeasurable("more than %d probe results" % MAX_PROBES)
    out: List[dict] = []
    dropped = set()
    for entry in raw:
        if not isinstance(entry, dict):
            raise BlindUnmeasurable("each probe result must be an object")
        rc = entry.get("rc")
        if isinstance(rc, bool) or not isinstance(rc, int) or rc not in (0, 1, 2):
            raise BlindUnmeasurable("a probe result rc must be 0, 1 or 2")
        probe: Dict[str, Any] = {"rc": rc}
        for key in ("id", "command"):
            if key in entry:
                if not _bounded_str(entry[key], MAX_TEXT):
                    raise BlindUnmeasurable("a probe %s must be a non-empty string" % key)
                probe[key] = entry[key]
        if "id" not in probe and "command" not in probe:
            raise BlindUnmeasurable("a probe result names an id or a command")
        dropped.update("probes." + str(k)[:40] for k in entry if k not in PROBE_KEYS)
        out.append(probe)
    out.sort(key=lambda p: canonical(p))
    return out, sorted(dropped)


def build_packet(diff: bytes, items: List[dict], probes: List[dict]) -> dict:
    return {"schema": PACKET_SCHEMA, "diff_b64": base64.b64encode(diff).decode("ascii"), "diff_sha256": sha256_hex(diff),
            "items": items, "probes": probes}


def parse_packet(raw: bytes) -> dict:
    """The validated packet inside ``raw``. BlindUnmeasurable when the bytes are empty / not JSON; ValueError (message =
    reason) when they parse but are not a well-formed packet, or are not in canonical form."""
    if not raw.strip():
        raise BlindUnmeasurable("packet is empty")
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise BlindUnmeasurable("packet is not JSON")
    if not isinstance(doc, dict) or doc.get("schema") != PACKET_SCHEMA or set(doc) != {"schema", "diff_b64", "diff_sha256", "items", "probes"}:
        raise ValueError("packet shape")
    try:
        diff = base64.b64decode(doc["diff_b64"], validate=True)
        items, d1 = clean_items(doc["items"])
        probes, d2 = clean_probes(doc["probes"])
    except (TypeError, ValueError, binascii.Error, BlindUnmeasurable):
        raise ValueError("packet fields")
    if d1 or d2 or items != doc["items"] or probes != doc["probes"] or sha256_hex(diff) != doc["diff_sha256"]:
        raise ValueError("packet content")
    if canonical(doc) != raw.rstrip(b"\n"):
        raise ValueError("packet not canonical")
    return doc


def compute_verdict(packet: dict) -> Tuple[str, str, List[str]]:
    """(verdict, reason, uncovered_item_ids), from the packet alone.

    unmeasurable: empty diff or 0 acceptance items; then any probe rc 1 -> fail; any probe rc 2 -> unmeasurable;
    an acceptance item without a rc 0 probe naming it -> fail; otherwise pass."""
    diff = base64.b64decode(packet["diff_b64"])
    items, probes = packet["items"], packet["probes"]
    covered = {p["id"] for p in probes if p.get("id") and p["rc"] == 0}
    uncovered = [i["id"] for i in items if i["id"] not in covered]
    if not diff:
        return "unmeasurable", "empty_diff", uncovered
    if not items:
        return "unmeasurable", "no_items", uncovered
    if any(p["rc"] == 1 for p in probes):
        return "fail", "probe_failed", uncovered
    if any(p["rc"] == 2 for p in probes):
        return "unmeasurable", "probe_unmeasurable", uncovered
    if uncovered:
        return "fail", "uncovered_item", uncovered
    return "pass", "ok", uncovered


def git_diff_bytes(repo: str, base: str, head: str) -> bytes:
    """``git diff base..head`` as bytes, with the options that make the bytes independent of local git configuration."""
    for rev in (base, head):
        if not isinstance(rev, str) or not rev or rev.startswith("-"):
            raise BlindUnmeasurable("base and head must be revisions")
    try:
        for rev in (base, head):
            ok = subprocess.run(["git", "-C", repo, "rev-parse", "--verify", "-q", rev + "^{commit}"], capture_output=True, check=False)
            if ok.returncode != 0:
                raise BlindUnmeasurable("revision not found")
        cp = subprocess.run(["git", "-C", repo, "diff", "--no-color", "--no-ext-diff", "--no-textconv", "--no-renames", "--binary",
                             "--src-prefix=a/", "--dst-prefix=b/", base + ".." + head], capture_output=True, check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        raise BlindUnmeasurable("git could not run (%s)" % type(exc).__name__)
    if cp.returncode != 0:
        raise BlindUnmeasurable("git diff failed")
    if len(cp.stdout) > MAX_DIFF_BYTES:
        raise BlindUnmeasurable("diff is larger than %d bytes" % MAX_DIFF_BYTES)
    return cp.stdout


# ---------------------------------------------------------------- hybrid keys

def _hex_field(doc: Any, name: str, size: Optional[int] = None) -> bytes:
    v = doc.get(name) if isinstance(doc, dict) else None
    if not isinstance(v, str) or not v or not _HEX.match(v) or len(v) % 2:
        raise BlindUnmeasurable("key file field %s is not hex" % name)
    raw = bytes.fromhex(v)
    if size is not None and len(raw) != size:
        raise BlindUnmeasurable("key file field %s has the wrong length" % name)
    return raw


def _composite(alg: Any) -> str:
    if not isinstance(alg, str) or not _ca.is_composite(alg):
        raise BlindUnmeasurable("the hybrid algorithm must be one of ml-dsa-44+ed25519, ml-dsa-65+ed25519, ml-dsa-87+ed25519")
    return alg


def key_id(public_key: bytes) -> str:
    return sha256_hex(public_key)[:16]


def generate_keypair(alg: str = DEFAULT_ALG, pq_seed: Optional[bytes] = None, ed_seed: Optional[bytes] = None) -> Tuple[dict, dict]:
    """(private key document, public key document). Seeds default to fresh random bytes."""
    alg = _composite(alg)
    pq_seed, ed_seed = pq_seed or os.urandom(32), ed_seed or os.urandom(32)
    pq_pub, _ = _mldsa_sign.keygen(alg.split("+")[0], pq_seed)
    ed_pub, _ = _wag.ed25519_public_and_sign(ed_seed)
    priv = {"schema": KEY_SCHEMA, "alg": alg, "pq_seed": pq_seed.hex(), "ed_seed": ed_seed.hex()}
    pub = {"schema": PUB_SCHEMA, "alg": alg, "public_key": (pq_pub + ed_pub).hex(), "key_id": key_id(pq_pub + ed_pub)}
    return priv, pub


def load_private(path: str) -> dict:
    doc = _read_json(path, "hybrid key file")
    if not isinstance(doc, dict) or doc.get("schema") != KEY_SCHEMA:
        raise BlindUnmeasurable("hybrid key file has the wrong shape")
    _composite(doc.get("alg"))
    _hex_field(doc, "pq_seed", 32)
    _hex_field(doc, "ed_seed", 32)
    return doc


def load_public(path: str) -> Tuple[str, bytes]:
    doc = _read_json(path, "hybrid public key file")
    if not isinstance(doc, dict) or doc.get("schema") != PUB_SCHEMA:
        raise BlindUnmeasurable("hybrid public key file has the wrong shape")
    alg = _composite(doc.get("alg"))
    return alg, _hex_field(doc, "public_key", _ca.REGISTRY[alg].pk_len)


def write_new(path: str, data: bytes, mode: int = 0o644) -> None:
    """Create ``path`` exclusively (never overwrites)."""
    try:
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0), mode)
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
    except OSError as exc:
        raise BlindUnmeasurable("output not created (%s)" % type(exc).__name__)


# ---------------------------------------------------------------- receipt

def _body(receipt: dict) -> dict:
    return {k: v for k, v in receipt.items() if k != "signature"}


def issue_receipt(packet_raw: bytes, packet: dict, private: dict, provenance: dict, rnd: bytes = b"") -> dict:
    """The signed receipt for ``packet``. The verdict is recomputed here, never read from the caller."""
    alg = private["alg"]
    pq_name = alg.split("+")[0]
    pq_seed, ed_seed = bytes.fromhex(private["pq_seed"]), bytes.fromhex(private["ed_seed"])
    pq_pub, pq_secret = _mldsa_sign.keygen(pq_name, pq_seed)
    ed_pub, ed_sign = _wag.ed25519_public_and_sign(ed_seed)
    verdict, _reason, _unc = compute_verdict(packet)
    body = {"schema": RECEIPT_SCHEMA, "alg": alg, "key_id": key_id(pq_pub + ed_pub), "packet_digest": sha256_hex(packet_raw),
            "verdict": verdict, "provenance": {"iss": provenance["iss"], "sub": provenance["sub"], "kid": provenance["kid"]}}
    signed = _ca.hybrid_message(alg, canonical(body))
    sig = _ca.join_composite(alg, {pq_name: _mldsa_sign.sign(pq_secret, signed, alg.encode("ascii"), rnd), "ed25519": ed_sign(signed)})
    check = _ca.verify(alg, pq_pub + ed_pub, canonical(body), sig, require_hybrid=True)
    if not check.ok:
        raise BlindUnmeasurable("the issued signature does not verify (%s)" % check.reason)
    return dict(body, signature=sig.hex())


def verify_receipt(receipt_raw: bytes, packet_raw: bytes, pub_alg: str, pub: bytes, ring: Optional[dict] = None,
                   trusted_iss: Sequence[str] = ()) -> dict:
    """Offline verification. Returns a report ``{"result", "rc", "reason", ...}``; never raises on caller bytes."""
    rep: Dict[str, Any] = {"result": "fail", "rc": 1, "reason": "ok", "checks": {}}
    chk = rep["checks"]

    def done(reason: str, result: str = "fail") -> dict:
        rep.update(result=result, rc=_RC[result], reason=reason)
        return rep

    if not receipt_raw.strip():
        raise BlindUnmeasurable("receipt is empty")
    try:
        receipt = json.loads(receipt_raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise BlindUnmeasurable("receipt is not JSON")
    if not isinstance(receipt, dict):
        raise BlindUnmeasurable("receipt is not an object")
    prov = receipt.get("provenance")
    shaped = (receipt.get("schema") == RECEIPT_SCHEMA and set(receipt) == {"schema", "alg", "key_id", "packet_digest", "verdict", "provenance", "signature"}
              and isinstance(receipt.get("alg"), str) and _ca.is_composite(receipt["alg"]) and isinstance(receipt.get("key_id"), str)
              and isinstance(receipt.get("packet_digest"), str) and receipt.get("verdict") in VERDICTS
              and isinstance(receipt.get("signature"), str) and _HEX.match(receipt["signature"] or "x") is not None
              and isinstance(prov, dict) and set(prov) == {"iss", "sub", "kid"} and all(isinstance(v, str) and v for v in prov.values()))
    if not shaped:
        return done("receipt_malformed")
    # 1. the packet is the one the receipt names
    chk["packet_digest"] = sha256_hex(packet_raw) == receipt["packet_digest"]
    verdict_ok = False
    try:
        packet = parse_packet(packet_raw)
        chk["packet_wellformed"] = True
        verdict_ok = compute_verdict(packet)[0] == receipt["verdict"]
    except (ValueError, BlindUnmeasurable):
        chk["packet_wellformed"] = False
    chk["verdict_recomputed"] = verdict_ok
    # 2. both signature halves (strict AND, every component evaluated)
    res = _ca.verify(receipt["alg"], pub, canonical(_body(receipt)), bytes.fromhex(receipt["signature"]) if len(receipt["signature"]) % 2 == 0 else b"",
                     key_alg=pub_alg, require_hybrid=True)
    chk["signature"] = bool(res.ok)
    rep["components"] = {k: v for k, v in res.components.items()}
    chk["key_id"] = receipt["key_id"] == key_id(pub)
    if ring is not None:
        chk["provenance"] = prov["iss"] in trusted_iss and prov["kid"] in ring
    rep["provenance"] = {"iss": prov["iss"], "sub": prov["sub"], "kid": prov["kid"], "checked": ring is not None}
    rep["verdict"] = receipt["verdict"]
    if not chk["packet_digest"]:
        return done("packet_digest_mismatch")
    if not chk["packet_wellformed"]:
        return done("packet_malformed")
    if not chk["signature"]:
        return done("bad_signature")
    if not chk["key_id"]:
        return done("key_mismatch")
    if not chk["verdict_recomputed"]:
        return done("verdict_mismatch")
    if ring is not None and not chk["provenance"]:
        return done("provenance_untrusted")
    if receipt["verdict"] == "fail":
        return done("verdict_fail")
    if receipt["verdict"] == "unmeasurable":
        return done("verdict_unmeasurable", "unmeasurable")
    return done("ok", "pass")


# ---------------------------------------------------------------- command line

def _emit(doc: dict) -> None:
    print(json.dumps(doc, sort_keys=True, ensure_ascii=False))


def _need(args, *names: str) -> None:
    for n in names:
        if not getattr(args, n, None):
            raise BlindUnmeasurable("--%s is required" % n.replace("_", "-"))


def _read_bytes(path: str, what: str) -> bytes:
    try:
        with open(path, "rb") as fh:
            raw = fh.read()
    except OSError as exc:
        raise BlindUnmeasurable("%s unreadable (%s)" % (what, type(exc).__name__))
    if not raw.strip():
        raise BlindUnmeasurable("%s is empty" % what)
    return raw


def _provenance(args) -> dict:
    """Iss / sub / kid from a workload assertion verified locally (the assertion is not kept)."""
    aud = args.aud or AUDIENCE
    if args.wag_token:
        _need(args, "jwks")
        if not args.trusted_iss:
            raise BlindUnmeasurable("--trusted-iss is required (at least one trusted issuer)")
        ring = _wag.load_jwks(args.jwks)
        token = _read_bytes(args.wag_token, "assertion file").decode("utf-8", "replace").strip()
        trusted = list(args.trusted_iss)
    elif args.wag_key:
        _need(args, "iss", "sub")
        signer = _wag.Signer(args.wag_alg, _wag.read_key_file(args.wag_key))
        token = _wag.issue_wag(signer, iss=args.iss, sub=args.sub, aud=aud, ttl=60)
        ring, trusted = {signer.kid: signer.public_jwk()}, [args.iss]
    else:
        raise BlindUnmeasurable("--wag-token (with --jwks and --trusted-iss) or --wag-key (with --iss and --sub) is required")
    res = _wag.verify_wag(token, ring, audience=aud, trusted_issuers=trusted)
    if not res.ok:
        raise _Rejected(res.reason)
    return _wag.provenance_record(res)


class _Rejected(Exception):
    pass


def run_cli(args) -> int:
    """`incierge blind-check keygen|pack|sign|verify`. rc 0 pass, 1 fail, 2 unmeasurable."""
    action = args.action
    doc: Dict[str, Any] = {"action": action}
    rc = 2
    try:
        if action == "keygen":
            _need(args, "hybrid_key", "hybrid_pub")
            priv, pub = generate_keypair(args.hybrid_alg)
            write_new(args.hybrid_key, canonical(priv) + b"\n", 0o600)
            write_new(args.hybrid_pub, canonical(pub) + b"\n")
            doc.update(result="pass", rc=0, reason="ok", alg=pub["alg"], key_id=pub["key_id"])
        elif action == "pack":
            _need(args, "base", "head", "items", "probe_results", "out")
            diff = git_diff_bytes(args.repo or ".", args.base, args.head)
            items, d1 = clean_items(_read_json(args.items, "items file"))
            probes, d2 = clean_probes(_read_json(args.probe_results, "probe results file"))
            packet = build_packet(diff, items, probes)
            raw = canonical(packet) + b"\n"
            verdict, reason, uncovered = compute_verdict(packet)
            write_new(args.out, raw)
            doc.update(result=verdict, rc=_RC[verdict], reason=reason, verdict=verdict, packet_digest=sha256_hex(raw),
                       diff_sha256=packet["diff_sha256"], dropped_keys=d1 + d2, uncovered=uncovered, packet=args.out)
        elif action == "sign":
            _need(args, "packet", "hybrid_key", "out")
            raw = _read_bytes(args.packet, "packet")
            try:
                packet = parse_packet(raw)
            except ValueError:
                raise BlindUnmeasurable("packet is not a well-formed blind packet")
            private = load_private(args.hybrid_key)
            try:
                prov = _provenance(args)
            except _Rejected as exc:
                doc.update(result="fail", rc=1, reason="wag_rejected", wag_reason=str(exc))
                return _finish(args, doc)
            receipt = issue_receipt(raw, packet, private, prov)
            write_new(args.out, canonical(receipt) + b"\n")
            doc.update(result=receipt["verdict"], rc=_RC[receipt["verdict"]], reason=compute_verdict(packet)[1], verdict=receipt["verdict"],
                       packet_digest=receipt["packet_digest"], provenance=receipt["provenance"], receipt=args.out)
        elif action == "verify":
            doc.update(verify_files(args.receipt, args.packet, args.hybrid_pub, args.jwks, args.trusted_iss))
        else:
            raise BlindUnmeasurable("unknown action")
        rc = int(doc["rc"])
    except (BlindUnmeasurable, _wag.WagUnmeasurable, ValueError) as exc:
        doc.update(result="unmeasurable", rc=2, reason="input_unreadable" if not isinstance(exc, BlindUnmeasurable) or "required" not in str(exc) else "missing_argument",
                   detail=str(exc)[:200])
        rc = 2
    return _finish(args, doc, rc)


def _finish(args, doc: dict, rc: Optional[int] = None) -> int:
    rc = int(doc["rc"]) if rc is None else rc
    if getattr(args, "prescription", False):
        from incierge.prescription import from_blind_check

        print(json.dumps(from_blind_check(doc, args), separators=(",", ":")))
    elif getattr(args, "json", False):
        _emit(doc)
    else:
        line = "blind-check %s: %s (%s)" % (doc.get("action"), doc.get("result"), doc.get("reason"))
        print(line)
        if doc.get("detail"):
            sys.stderr.write("blind-check: %s\n" % doc["detail"])
    return rc


def verify_files(receipt: Optional[str], packet: Optional[str], hybrid_pub: Optional[str], jwks: Optional[str] = None,
                 trusted_iss: Optional[Sequence[str]] = None) -> Dict[str, Any]:
    """The verify action on files (CLI and Guard MCP tool). BlindUnmeasurable / WagUnmeasurable when an input is missing
    or unreadable."""
    for name, value in (("receipt", receipt), ("packet", packet), ("hybrid-pub", hybrid_pub)):
        if not value:
            raise BlindUnmeasurable("--%s is required" % name)
    if bool(jwks) != bool(trusted_iss):
        raise BlindUnmeasurable("--jwks and --trusted-iss go together")
    receipt_raw, packet_raw = _read_bytes(receipt, "receipt"), _read_bytes(packet, "packet")
    pub_alg, pub = load_public(hybrid_pub)
    ring = _wag.load_jwks(jwks) if jwks else None
    return verify_receipt(receipt_raw, packet_raw, pub_alg, pub, ring, list(trusted_iss or ()))


def verify_for_tool(repo_root: str, receipt: str, packet: str, hybrid_pub: str, jwks: Optional[str] = None,
                    trusted_iss: Optional[Sequence[str]] = None) -> Dict[str, Any]:
    """:func:`verify_files` for the Guard MCP tool: relative paths resolve against ``repo_root``; never raises."""
    def p(x):
        return x if (not x or os.path.isabs(x)) else os.path.join(repo_root, x)

    try:
        out = verify_files(p(receipt), p(packet), p(hybrid_pub), p(jwks) if jwks else None, trusted_iss)
    except (BlindUnmeasurable, _wag.WagUnmeasurable) as exc:
        out = {"result": "unmeasurable", "rc": 2, "reason": "input_unreadable", "detail": str(exc)[:200]}
    out["action"] = "verify"
    return out
