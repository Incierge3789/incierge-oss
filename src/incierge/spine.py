#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""incierge.spine - Scoped State Spine: a hash-chained record of what a repository run has already learned.

A spine is a JSONL file (default ``.incierge/spine.jsonl``) of three kinds of facts, each tied to repo-relative paths:

    rejected   a hypothesis or approach that was tried and rejected, with why
    verified   a condition that was checked, with the check command and its rc
    failure    a failure pattern: its signature and the paths it shows up in

Each row is ``{seq, ts, kind, paths, text, [cmd, rc | signature], [workload], prev, hash}``. ``prev`` is the hash of the
previous row (64 zeros for the first), ``hash`` is the SHA-256 of the canonical JSON of the row without ``hash``
(sorted keys, compact separators, ASCII). ``workload`` is ``{iss, sub, kid}`` of a workload assertion that was verified
locally with ``incierge.wag``; the token, the signature and every secret stay out of the file.

Three actions, with the exit contract of every incierge check (0 pass, 1 fail, 2 unmeasurable):

    append    add one row under an exclusive lock; a spine that does not verify is never extended
    verify    walk the chain: 0 intact, 1 tampered (edited, deleted, reordered or forked row; first bad seq named),
              2 missing, unreadable or empty (zero rows is not a pass)
    project   verify first, then return the smallest context relevant to a set of changed paths, within a token budget

Relevance of one row to a set of changed paths is the best score over (row path, changed path) pairs:
exact file 4, same directory 3, the row path is a directory containing the changed path 2, the changed path is a
directory containing the row path 1, otherwise the row is not relevant. Order: score high to low, then rejected and
failure rows before verified rows, then newest first. Rows are taken in that order until the compact JSON
(``ceil(len / 3)`` tokens, as the prescription) would exceed the budget; the rest are counted in ``omitted``. A valid
spine with no relevant row projects an empty list and rc 0 ("nothing known about these paths"); that is the only
rc 0 with no rows, and a missing, unreadable or tampered spine never gets there.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import posixpath
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

GENESIS = "0" * 64
KINDS = ("rejected", "verified", "failure")
DEFAULT_FILE = ".incierge/spine.jsonl"
DEFAULT_BUDGET = 300
MAX_TEXT = 400
MAX_SHORT = 100
MAX_PATHS = 20
MAX_CMD = 300
MAX_BYTES = 64 * 1024 * 1024
_SCORE_NAMES = {4: "exact", 3: "same_dir", 2: "ancestor", 1: "descendant"}
_DRIVE = re.compile(r"^[A-Za-z]:")
_HASH = re.compile(r"^[0-9a-f]{64}$")


class SpineUnmeasurable(Exception):
    """The spine (or an input) could not be read or used: rc 2, never a pass."""


# ---------------------------------------------------------------- rows

def canonical(row: Dict[str, Any]) -> str:
    """The canonical JSON of a row without its ``hash`` (the bytes that are hashed)."""
    body = {k: v for k, v in row.items() if k != "hash"}
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def row_hash(row: Dict[str, Any]) -> str:
    return hashlib.sha256(canonical(row).encode("ascii")).hexdigest()


def encode_row(row: Dict[str, Any]) -> bytes:
    """One JSONL line, LF only (the same bytes on every platform)."""
    return (json.dumps(row, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n").encode("ascii")


def normalize_path(raw: Any, root: Optional[Path] = None, allow_root: bool = False) -> str:
    """A repo-relative path with forward slashes, no leading ``./``, no trailing slash, no ``..``."""
    if not isinstance(raw, str):
        raise ValueError("a path must be a string")
    s = raw.strip().replace("\\", "/")
    if not s and not allow_root:
        raise ValueError("an empty path")
    if _DRIVE.match(s):
        raise ValueError("a path must be relative to the repository: %s" % _show(raw))
    if s.startswith("/"):
        if root is None:
            raise ValueError("a path must be relative to the repository: %s" % _show(raw))
        try:
            s = Path(s).resolve().relative_to(Path(root).resolve()).as_posix()
        except (ValueError, OSError):
            raise ValueError("a path outside the repository: %s" % _show(raw))
    n = posixpath.normpath(s) if s else "."
    if n == ".":
        if allow_root:
            return ""
        raise ValueError("the repository root is not a path of a fact")
    if n == ".." or n.startswith("../") or n.startswith("/"):
        raise ValueError("a path outside the repository: %s" % _show(raw))
    if len(n) > 200:
        raise ValueError("a path longer than 200 characters")
    return n


def _show(s: Any) -> str:
    return "".join(c if " " <= c <= "~" else "?" for c in str(s))[:60]


def _one_line(text: Any, limit: int) -> str:
    return re.sub(r"\s+", " ", str(text if text is not None else "")).strip()[:limit]


def _ascii_line(text: Any, limit: int) -> str:
    s = re.sub(r"\s+", " ", str(text if text is not None else "")).strip()
    s = "".join(c if " " <= c <= "~" else "?" for c in s)
    return s if len(s) <= limit else s[: max(0, limit - 3)] + "..."


# ---------------------------------------------------------------- reading and verifying

def _read_bytes(path: Path) -> bytes:
    try:
        if path.stat().st_size > MAX_BYTES:
            raise SpineUnmeasurable("the spine file is larger than %d bytes" % MAX_BYTES)
        return path.read_bytes()
    except FileNotFoundError:
        raise SpineUnmeasurable("the spine file does not exist: %s" % _show(path.name))
    except OSError as exc:
        raise SpineUnmeasurable("the spine file cannot be read (%s)" % type(exc).__name__)


def _check_row(row: Any, pos: int, prev: str) -> Optional[str]:
    """The reason row ``pos`` does not belong after ``prev``, or None."""
    if not isinstance(row, dict):
        return "row_not_an_object"
    if row.get("seq") != pos or isinstance(row.get("seq"), bool):
        return "seq_mismatch: expected %d" % pos
    if row.get("prev") != prev:
        return "prev_mismatch: the row does not follow the previous row"
    h = row.get("hash")
    if not isinstance(h, str) or not _HASH.match(h) or h != row_hash(row):
        return "hash_mismatch: the row was edited"
    if row.get("kind") not in KINDS:
        return "bad_kind"
    if not isinstance(row.get("text"), str) or not isinstance(row.get("ts"), str):
        return "bad_field"
    paths = row.get("paths")
    if not isinstance(paths, list) or not paths or not all(isinstance(p, str) and p for p in paths):
        return "bad_paths"
    return None


def verify_file(path: Path, expect_head: Optional[str] = None) -> Dict[str, Any]:
    """Walk the chain. Raises SpineUnmeasurable for a missing, unreadable or empty file; otherwise a document with
    ``ok`` (intact), ``count``, ``head`` and, when not intact, ``bad_seq`` and ``reason``. The rows are returned
    under ``rows`` only for an intact chain."""
    data = _read_bytes(path)
    if not data.strip():
        raise SpineUnmeasurable("the spine file is empty: zero rows is not a pass")
    lines = data.split(b"\n")
    tail = lines.pop()
    rows: List[Dict[str, Any]] = []
    prev = GENESIS
    for pos, raw in enumerate(lines, 1):
        try:
            row = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return _broken(rows, pos, "bad_json")
        why = _check_row(row, pos, prev)
        if why:
            return _broken(rows, pos, why)
        rows.append(row)
        prev = row["hash"]
    if tail:
        return _broken(rows, len(rows) + 1, "no_trailing_newline: the last row is cut short")
    if expect_head is not None and expect_head != prev:
        return _broken(rows, len(rows), "head_mismatch: the chain does not end at the expected head")
    return {"ok": True, "count": len(rows), "head": prev, "rows": rows}


def _broken(rows: List[Dict[str, Any]], seq: int, reason: str) -> Dict[str, Any]:
    return {"ok": False, "count": len(rows), "head": rows[-1]["hash"] if rows else GENESIS, "bad_seq": seq, "reason": reason}


def _public(res: Dict[str, Any]) -> Dict[str, Any]:
    return {k: v for k, v in res.items() if k != "rows"}


# ---------------------------------------------------------------- append

def _utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def build_row(seq: int, prev: str, kind: str, paths: Sequence[str], text: str, ts: Optional[str] = None,
              cmd: Optional[str] = None, rc: Optional[int] = None, signature: Optional[str] = None,
              workload: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    row: Dict[str, Any] = {"seq": seq, "ts": ts or _utc_now(), "kind": kind, "paths": list(paths), "text": text}
    if cmd is not None:
        row["cmd"] = cmd
    if rc is not None:
        row["rc"] = rc
    if signature is not None:
        row["signature"] = signature
    if workload:
        row["workload"] = {k: workload[k] for k in ("iss", "sub", "kid") if workload.get(k) is not None}
    row["prev"] = prev
    row["hash"] = row_hash(row)
    return row


def _validate_fact(kind: str, text: str, paths: Sequence[str], cmd: Optional[str], rc: Optional[int],
                   signature: Optional[str]) -> None:
    if kind not in KINDS:
        raise ValueError("kind must be one of %s" % ", ".join(KINDS))
    if not text.strip():
        raise ValueError("text is required")
    if not paths:
        raise ValueError("at least one path is required (a fact without a path is never projected)")
    if len(paths) > MAX_PATHS:
        raise ValueError("at most %d paths per row" % MAX_PATHS)
    if kind == "verified" and (not cmd or rc is None):
        raise ValueError("a verified row names the check command (--cmd) and its rc (--rc)")
    if kind == "failure" and not signature:
        raise ValueError("a failure row names its signature (--signature)")
    if rc is not None and not (isinstance(rc, int) and not isinstance(rc, bool) and 0 <= rc <= 255):
        raise ValueError("rc must be an integer 0..255")


def append_row(path: Path, kind: str, text: str, raw_paths: Sequence[str], *, root: Optional[Path] = None,
               ts: Optional[str] = None, cmd: Optional[str] = None, rc: Optional[int] = None,
               signature: Optional[str] = None, workload: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Append one row. Returns ``{"ok": True, "row": ...}``; ``{"ok": False, "bad_seq", "reason"}`` when the existing
    chain does not verify (nothing is written). Raises ValueError for a bad fact and SpineUnmeasurable when the file
    cannot be locked, read or written."""
    paths = sorted({normalize_path(p, root) for p in raw_paths})
    text = _one_line(text, MAX_TEXT)
    cmd = _one_line(cmd, MAX_CMD) if cmd is not None else None
    signature = _one_line(signature, MAX_TEXT) if signature is not None else None
    if ts is not None:
        ts = _one_line(ts, 40)
        if not ts:
            raise ValueError("ts must not be empty")
    _validate_fact(kind, text, paths, cmd, rc, signature)
    from incierge.guard.mcp_server import _exclusive_file_lock  # one lock helper for every hash-chained file

    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with _exclusive_file_lock(path.with_name(path.name + ".lock")):
            seq, prev = 1, GENESIS
            if path.exists() and path.stat().st_size > 0:
                res = verify_file(path)
                if not res["ok"]:
                    return _public(res)
                seq, prev = res["count"] + 1, res["head"]
            row = build_row(seq, prev, kind, paths, text, ts, cmd, rc, signature, workload)
            fd = os.open(str(path), os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_BINARY", 0), 0o644)
            try:
                os.write(fd, encode_row(row))  # one write of one whole line, under the lock
                os.fsync(fd)
            finally:
                os.close(fd)
    except (OSError, RuntimeError, TimeoutError) as exc:
        raise SpineUnmeasurable("the spine cannot be written (%s)" % type(exc).__name__)
    return {"ok": True, "row": row}


# ---------------------------------------------------------------- project

def score_pair(row_path: str, changed: str) -> int:
    """Relevance of one row path to one changed path (see the module doc). Both are normalized."""
    if row_path == changed:
        return 4
    if posixpath.dirname(row_path) == posixpath.dirname(changed) and changed != "":
        return 3
    if changed and row_path and changed.startswith(row_path + "/"):
        return 2
    if row_path.startswith(changed + "/") or changed == "":
        return 1
    return 0


def score_row(row: Dict[str, Any], changed: Sequence[str]) -> Tuple[int, str]:
    """The best score of ``row`` against the changed paths, and the row path that earned it."""
    best, where = 0, ""
    for rp in row["paths"]:
        for cp in changed:
            s = score_pair(rp, cp)
            if s > best or (s == best and s > 0 and rp < where):
                best, where = s, rp
    return best, where


def _doc(rows: List[Dict[str, Any]], count: int, head: str, relevant: int) -> Dict[str, Any]:
    return {"ok": True, "rc": 0, "action": "project", "count": count, "head": head[:12], "relevant": relevant,
            "omitted": relevant - len(rows), "rows": rows}


def estimate_tokens(doc: Dict[str, Any]) -> int:
    return -(-len(json.dumps(doc, separators=(",", ":"), ensure_ascii=True)) // 3)


def project_rows(rows: Sequence[Dict[str, Any]], changed: Sequence[str], budget: int, head: str = GENESIS) -> Dict[str, Any]:
    """The projection document for an already verified chain."""
    scored = []
    for r in rows:
        s, where = score_row(r, changed)
        if s > 0:
            scored.append((s, 0 if r["kind"] in ("rejected", "failure") else 1, r["seq"], where, r))
    scored.sort(key=lambda t: (-t[0], t[1], -t[2]))
    out: List[Dict[str, Any]] = []
    if estimate_tokens(_doc(out, len(rows), head, len(scored))) > budget:
        raise SpineUnmeasurable("the budget of %d tokens cannot hold even an empty projection" % budget)
    for s, _cls, seq, where, r in scored:
        short = {"id": "S%d" % seq, "kind": r["kind"], "path": _ascii_line(where, 60), "text": _ascii_line(r["text"], MAX_SHORT)}
        if estimate_tokens(_doc(out + [short], len(rows), head, len(scored))) > budget:
            break
        out.append(short)
    return _doc(out, len(rows), head, len(scored))


def project_file(path: Path, raw_paths: Sequence[str], budget: int = DEFAULT_BUDGET, root: Optional[Path] = None) -> Dict[str, Any]:
    """Verify, then project. A broken chain returns ``{"ok": False, "rc": 1, ...}`` and no rows."""
    if isinstance(budget, bool) or not isinstance(budget, int) or budget < 1:
        raise SpineUnmeasurable("the budget must be a positive integer")
    changed = []
    try:
        for p in raw_paths:
            n = normalize_path(p, root, allow_root=True)
            if n not in changed:
                changed.append(n)
    except ValueError as exc:
        raise SpineUnmeasurable(str(exc))
    if not changed:
        raise SpineUnmeasurable("at least one changed path is required")
    res = verify_file(path)
    if not res["ok"]:
        return dict(_public(res), rc=1, action="project")
    return project_rows(res["rows"], changed, budget, res["head"])


# ---------------------------------------------------------------- prescription

def _repro(action: str, args: Any) -> str:
    f = getattr(args, "file", None) or DEFAULT_FILE
    base = "incierge spine %s --file %s" % (action, f if re.fullmatch(r"[A-Za-z0-9_./:\\-]+", f) else "'<the spine file>'")
    if action == "project":
        paths = str(getattr(args, "paths", None) or "PATH")
        base += " --paths %s" % (paths if len(paths) <= 40 and re.fullmatch(r"[A-Za-z0-9_./,-]+", paths) else "'<changed paths>'")
    return base if len(base) <= 150 else "incierge spine %s --file '<the spine file>'" % action


def prescription_for(doc: Dict[str, Any], args: Any) -> Dict[str, Any]:
    """The six-key prescription of a spine result document."""
    from incierge.prescription import make

    action = str(doc.get("action") or getattr(args, "action", None) or "verify")
    rc = doc.get("rc") if doc.get("rc") in (0, 1, 2) else 2
    check = "spine.verify" if action in ("verify", "project", "append") else "spine.%s" % action
    if action == "append" and doc.get("reason") == "unmeasurable":
        check = "spine.append"
    f = getattr(args, "file", None) or DEFAULT_FILE
    if rc == 0:
        rows = doc.get("rows") or []
        return make("pass", 0, changed_paths=[r.get("path") for r in rows],
                    next_step="none: %s" % ("%d relevant row(s) listed" % len(rows) if action == "project" else "the chain is intact"))
    if rc == 1:
        why = str(doc.get("reason") or "the chain does not verify").split(":")[0]
        return make("fail", 1, check, _repro("verify" if action != "append" else "append", args), [f],
                    "the chain broke at seq %s (%s): restore the file from version control, then re-run" % (doc.get("bad_seq", "?"), why))
    return make("unmeasurable", 2, check, _repro(action, args), [f],
                "make the spine readable and non-empty (%s), then re-run" % _ascii_line(doc.get("detail") or "see failed_check", 60))


# ---------------------------------------------------------------- command line (called from incierge.cli)

def _emit(doc: Dict[str, Any]) -> None:
    print(json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=True))


def _workload(args: Any) -> Optional[Dict[str, Any]]:
    """Verify the workload assertion given on the command line; None when none was given. A rejected assertion raises
    PermissionError (rc 1: nothing is appended); an unreadable input raises SpineUnmeasurable."""
    if not args.token_file:
        return None
    from incierge import wag

    for name in ("jwks", "aud"):
        if not getattr(args, name):
            raise SpineUnmeasurable("--%s is required with --token-file" % name)
    if not args.trusted_iss:
        raise SpineUnmeasurable("--trusted-iss is required with --token-file")
    try:
        keyring = wag.load_jwks(args.jwks)
        token = Path(args.token_file).read_text(encoding="utf-8").strip()
    except (wag.WagUnmeasurable, ValueError, OSError, UnicodeDecodeError) as exc:
        raise SpineUnmeasurable("the assertion inputs cannot be read (%s)" % type(exc).__name__)
    res = wag.verify_wag(token, keyring, audience=args.aud, trusted_issuers=args.trusted_iss)
    if not res.ok:
        raise PermissionError(res.reason)
    prov = wag.provenance_record(res)
    return {"iss": prov["iss"], "sub": prov["sub"], "kid": prov["kid"]}


def _split(text: Optional[str]) -> List[str]:
    return [p for p in (text or "").split(",") if p.strip()]


def run_cli(args: Any) -> int:
    """`incierge spine append|verify|project`. rc 0 pass, 1 fail (tampered chain, rejected assertion), 2 unmeasurable."""
    action = args.action
    root = Path(getattr(args, "repo", None) or ".")
    path = Path(args.file) if args.file else root / DEFAULT_FILE
    doc: Dict[str, Any]
    try:
        if action == "append":
            if not args.kind or args.text is None:
                raise SpineUnmeasurable("--kind and --text are required")
            try:
                workload = _workload(args)
            except PermissionError as exc:
                doc = {"ok": False, "rc": 1, "action": action, "reason": "assertion_rejected: %s" % exc}
                return _finish(doc, args, 1)
            try:
                res = append_row(path, args.kind, args.text, _split(args.paths), root=root, ts=args.ts, cmd=args.cmd,
                                 rc=args.rc, signature=args.signature, workload=workload)
            except ValueError as exc:
                raise SpineUnmeasurable(str(exc))
            if res["ok"]:
                doc = {"ok": True, "rc": 0, "action": action, "seq": res["row"]["seq"], "hash": res["row"]["hash"],
                       "kind": res["row"]["kind"]}
                return _finish(doc, args, 0)
            doc = dict(res, rc=1, action=action)
            return _finish(doc, args, 1)
        if action == "verify":
            res = verify_file(path, args.expect_head)
            doc = dict(_public(res), rc=0 if res["ok"] else 1, action=action)
            return _finish(doc, args, doc["rc"])
        if action == "project":
            if not args.paths:
                raise SpineUnmeasurable("--paths is required")
            doc = project_file(path, _split(args.paths), args.budget, root)
            return _finish(doc, args, doc["rc"])
        raise SpineUnmeasurable("unknown action")
    except SpineUnmeasurable as exc:
        sys.stderr.write("spine: unmeasurable: %s\n" % exc)
        doc = {"ok": False, "rc": 2, "action": action, "reason": "unmeasurable", "detail": _ascii_line(exc, 200)}
        return _finish(doc, args, 2, quiet=True)


def _finish(doc: Dict[str, Any], args: Any, rc: int, quiet: bool = False) -> int:
    if getattr(args, "prescription", False):
        print(json.dumps(prescription_for(doc, args), separators=(",", ":"), ensure_ascii=True))
    elif getattr(args, "json", False) or quiet:
        _emit(doc)
    else:
        print(_text(doc))
    return rc


def _text(doc: Dict[str, Any]) -> str:
    action = doc.get("action")
    if action == "append" and doc.get("ok"):
        return "appended S%d %s %s" % (doc["seq"], doc["kind"], doc["hash"][:12])
    if action == "project" and doc.get("ok"):
        lines = ["%s %s %s: %s" % (r["id"], r["kind"], r["path"], r["text"]) for r in doc["rows"]]
        lines.append("%d of %d relevant row(s) listed (%d omitted); chain intact, head %s" % (
            len(doc["rows"]), doc["relevant"], doc["omitted"], doc["head"]))
        return "\n".join(lines)
    if doc.get("ok"):
        return "intact: %d row(s), head %s" % (doc["count"], doc["head"][:12])
    return "%s at seq %s: %s" % ("FAIL" if doc.get("rc") == 1 else "UNMEASURABLE", doc.get("bad_seq", "-"),
                                 doc.get("reason", "unknown"))
