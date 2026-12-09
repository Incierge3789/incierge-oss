# SPDX-License-Identifier: Apache-2.0
# -*- coding: utf-8 -*-
"""Spec decomposer: split a Markdown spec / issue text into stable, individually checkable items, then check that
every requirement and acceptance item is covered by evidence (the Full-Item Coverage Check). Standard library only,
deterministic: the same input gives byte-identical output (sorted keys, no timestamps, no randomness).

Item kinds
* ``requirement``: a numbered line (``1.`` ``1)`` ``(1)`` ``1.2.3`` ``1、``) outside a code fence.
* ``acceptance``: a bullet / numbered line under a heading such as "Acceptance", "Done when" or a CJK equivalent, or a
  ``- [ ]`` / ``- [x]`` checkbox anywhere.
* ``path``: a target path (a backtick path-like token, or a bare token with a directory and a known file extension).
* ``command``: a verification command skeleton (an inline code span or a fenced line that starts with a build / test
  tool such as ``pytest`` or ``cargo test``).

An id is ``<PREFIX>-<12 hex>``: the first 12 hex digits of sha256 over the kind and the normalized text (NFKC,
lower-cased, whitespace collapsed, list numbering and checkbox removed). It does not depend on the line number, so an item
keeps its id when the spec is reordered. Identical items collapse to the first occurrence. Nothing inside a code fence
is read as a heading or a requirement; only commands are taken from fences.

Coverage (:func:`coverage`). An item is covered when evidence mentions its id (case-insensitive substring), or when its
key tokens are present: the key tokens are the ASCII words of 3 or more characters (``[a-z0-9_]``, minus a small stop
list) plus the character bigrams of every run of 2 or more CJK characters; an ASCII token is present when it is a whole
word of the evidence, a bigram when it is a substring of the normalized evidence; the item is covered when at least 80
percent of its key tokens are present and at least one is. An item with no key tokens is covered by id only.

Exit contract of ``incierge spec``: 0 = pass, 1 = fail (an uncovered item), 2 = unmeasurable (unreadable or empty
input, a spec that yields no requirement or acceptance item; never read as a pass).
"""
from __future__ import annotations

import hashlib
import json
import re
import sys
import unicodedata
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

SCHEMA = "incierge.spec.v1"
MAX_BYTES = 4 * 1024 * 1024
ID_HEX = 12
COVER_RATIO = 0.8
PREFIX = {"requirement": "REQ", "acceptance": "ACC", "path": "PTH", "command": "CMD"}
COUNTED = ("requirement", "acceptance")

COMMAND_WORDS = frozenset((
    "pytest", "python", "python3", "py", "cargo", "npm", "npx", "pnpm", "yarn", "make", "go", "node", "bash", "sh",
    "ruff", "mypy", "tox", "incierge", "uv", "pip", "pip3", "gradle", "mvn", "dotnet", "swift", "deno", "bun", "cmake",
    "ctest", "flake8", "black", "unittest", "nox", "poetry", "pre-commit",
))
_BARE_OK = frozenset(("pytest", "tox", "ruff", "mypy", "nox", "ctest"))
_EXTS = ("py", "md", "json", "toml", "rs", "ts", "tsx", "js", "jsx", "yml", "yaml", "txt", "sh", "go", "c", "h", "cpp",
         "cfg", "ini", "html", "css", "sql", "lock", "java", "kt", "swift", "rb", "cs")
_ACC_HEAD = re.compile(r"acceptance|done\s+when|definition\s+of\s+done|success\s+criteria|受入|受け入れ|完了の判定|完了条件|合格", re.I)
_STOP = frozenset(("the", "and", "for", "with", "that", "this", "from", "are", "was", "not", "has", "have", "all", "any",
                   "must", "should", "shall", "can", "will", "when", "then", "than", "its", "into", "each", "per", "via"))

_FENCE = re.compile(r"^ {0,3}(`{3,}|~{3,})(.*)$")
_HEAD = re.compile(r"^ {0,3}(#{1,6})\s+(.*?)\s*#*\s*$")
_NUM = re.compile(r"^(\s*)(?:\d+(?:\.\d+)*[.)]|\(\d+\)|（\d+）|\d+[、．])\s+(.*)$")
_BUL = re.compile(r"^(\s*)[-*+]\s+(.*)$")
_BOX = re.compile(r"^\[([ xX])\]\s+(.*)$")
_SPAN = re.compile(r"`([^`\n]+)`")
_PATHCH = re.compile(r"^[\w.*?\[\]{}/~@+-]+$")
_BAREPATH = re.compile(r"(?<![\w./:@-])((?:[\w.*-]+/)+[\w*-]+\.(?:%s))(?![\w/])" % "|".join(_EXTS))
_EXTRE = re.compile(r"^[\w.*-]+\.(?:%s)$" % "|".join(_EXTS))
_WORD = re.compile(r"[a-z0-9_]{3,}")
_CJK = re.compile(r"[぀-ヿ㐀-䶿一-鿿豈-﫿]{2,}")


class SpecUnmeasurable(Exception):
    """The input could not be read, or is empty: the check did not run (CLI rc 2), never a pass."""


def normalize(text: str) -> str:
    return re.sub(r"\s+", " ", unicodedata.normalize("NFKC", text)).strip().lower()


def item_id(kind: str, text: str) -> str:
    digest = hashlib.sha256((kind + "\0" + normalize(text)).encode("utf-8")).hexdigest()
    return "%s-%s" % (PREFIX[kind], digest[:ID_HEX])


def _tidy(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip()


def _is_path(tok: str) -> bool:
    t = tok.strip()
    if not t or len(t) > 200 or "://" in t or t[0] in "-$@" or not re.search(r"[A-Za-z0-9]", t) or not _PATHCH.match(t):
        return False
    if "/" in t:
        return not re.fullmatch(r"[\d./]+", t) and t.strip("/") != ""
    return bool(_EXTRE.match(t))


def _command_of(text: str) -> Optional[str]:
    """The command skeleton in ``text`` (one line), or None when it does not start with a known tool."""
    t = text.strip()
    for pre in ("$ ", "> "):
        if t.startswith(pre):
            t = t[len(pre):].lstrip()
    words = t.split()
    while words and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=\S*$", words[0]):
        words = words[1:]
    if not words:
        return None
    head = words[0]
    if head not in COMMAND_WORDS or head.startswith("#"):
        return None
    if len(words) < 2 and head not in _BARE_OK:
        return None
    return " ".join(words)


def decompose(text: str) -> Dict[str, Any]:
    """The stable item list of a spec text."""
    text = text.lstrip("﻿").replace("\r\n", "\n").replace("\r", "\n")
    items: Dict[str, Dict[str, Any]] = {}

    def add(kind: str, body: str, line: int, section: str) -> None:
        body = _tidy(body)
        if not body or not normalize(body):
            return
        iid = item_id(kind, body)
        if iid not in items:
            items[iid] = {"id": iid, "kind": kind, "line": line, "section": section, "text": body}

    heads: List[Tuple[int, str]] = []
    fence: Optional[Tuple[str, int]] = None
    pending: Optional[Tuple[int, str]] = None          # a fenced command continued by a trailing backslash
    open_item: Optional[Dict[str, Any]] = None
    open_indent = 0
    lines = text.split("\n")

    def add_cmd(cmd: str, line: int, sec: str) -> None:
        add("command", cmd, line, sec)
        for tok in cmd.split()[1:]:
            if _is_path(tok):
                add("path", tok, line, sec)

    def section() -> str:
        return " > ".join(h for _, h in heads)

    for no, raw in enumerate(lines, start=1):
        fm = _FENCE.match(raw)
        if fence is not None:
            ch, ln = fence
            if fm and fm.group(1)[0] == ch and len(fm.group(1)) >= ln and not fm.group(2).strip():
                fence, pending = None, None
                continue
            line = raw.strip()
            if pending is not None:
                joined = pending[1] + " " + line.rstrip("\\").strip()
                if line.endswith("\\"):
                    pending = (pending[0], joined)
                else:
                    cmd = _command_of(joined)
                    if cmd:
                        add_cmd(cmd, pending[0], section())
                    pending = None
                continue
            if line.endswith("\\") and _command_of(line.rstrip("\\")):
                pending = (no, line.rstrip("\\").strip())
                continue
            cmd = _command_of(line)
            if cmd:
                add_cmd(cmd, no, section())
            continue
        if fm:
            fence = (fm.group(1)[0], len(fm.group(1)))
            open_item = None
            continue
        if not raw.strip():
            open_item = None
            continue
        hm = _HEAD.match(raw)
        if hm:
            level = len(hm.group(1))
            while heads and heads[-1][0] >= level:
                heads.pop()
            heads.append((level, _tidy(hm.group(2))))
            open_item = None
            continue
        in_acc = any(_ACC_HEAD.search(h) for _, h in heads)
        sec = section()
        body, kind, indent = None, None, 0
        nm, bm = _NUM.match(raw), _BUL.match(raw)
        if nm:
            indent, body, kind = len(nm.group(1)), nm.group(2), "acceptance" if in_acc else "requirement"
        elif bm:
            indent, body = len(bm.group(1)), bm.group(2)
            kind = "acceptance" if in_acc else None
        if body is not None:
            box = _BOX.match(body)
            if box:
                body, kind = box.group(2), "acceptance"
            if kind:
                add(kind, body, no, sec)
                cand = items.get(item_id(kind, _tidy(body))) if _tidy(body) else None
                open_item = cand if cand is not None and cand["line"] == no else None
                open_indent = indent
            else:
                open_item = None
            _scan_inline(body, no, sec, add_cmd, add)
            continue
        if open_item is not None and len(raw) - len(raw.lstrip()) > open_indent:
            open_item["text"] = _tidy(open_item["text"] + " " + raw)
        else:
            open_item = None
        _scan_inline(raw, no, sec, add_cmd, add)

    out = sorted(items.values(), key=lambda i: (i["line"], i["kind"], i["id"]))
    for it in out:  # a continuation line changes the text, so the id is recomputed from the final text
        it["id"] = item_id(it["kind"], it["text"])
    out = _dedupe(out)
    counts = {k: sum(1 for i in out if i["kind"] == k) for k in sorted(PREFIX)}
    return {"schema": SCHEMA, "counts": counts, "items": out}


def _dedupe(items: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    seen: Set[str] = set()
    res = []
    for i in items:
        if i["id"] not in seen:
            seen.add(i["id"])
            res.append(i)
    return res


def _scan_inline(line: str, no: int, sec: str, add_cmd, add) -> None:
    for m in _SPAN.finditer(line):
        span = m.group(1).strip()
        cmd = _command_of(span)
        if cmd:
            add_cmd(cmd, no, sec)
        elif _is_path(span):
            add("path", span, no, sec)
    rest = _SPAN.sub(" ", line)
    for m in _BAREPATH.finditer(rest):
        if _is_path(m.group(1)):
            add("path", m.group(1), no, sec)


# ------------------------------------------------------------------------------------------------ coverage

def key_tokens(text: str) -> Tuple[List[str], List[str]]:
    """(ASCII words, CJK bigrams) of an item text, each sorted and unique."""
    n = normalize(text)
    words = sorted({w for w in _WORD.findall(n) if w not in _STOP})
    grams: Set[str] = set()
    for run in _CJK.findall(n):
        grams.update(run[i:i + 2] for i in range(len(run) - 1))
    return words, sorted(grams)


def _covered(item: Dict[str, Any], ev_norm: str, ev_words: Set[str]) -> Optional[str]:
    if item["id"].lower() in ev_norm:
        return "id"
    words, grams = key_tokens(item["text"])
    total = len(words) + len(grams)
    if not total:
        return None
    hit = sum(1 for w in words if w in ev_words) + sum(1 for g in grams if g in ev_norm)
    return "tokens" if hit >= 1 and hit / total >= COVER_RATIO else None


def coverage(spec_text: str, evidence: Sequence[str]) -> Dict[str, Any]:
    """Full-Item Coverage Check of ``spec_text`` against the evidence texts. Never returns rc 0 for 0 items."""
    doc = decompose(spec_text)
    counted = [i for i in doc["items"] if i["kind"] in COUNTED]
    if not counted:
        return {"schema": SCHEMA, "result": "unmeasurable", "rc": 2, "why": "the spec yields no requirement or acceptance item",
                "items": 0, "covered": [], "uncovered": []}
    if not evidence or not any(normalize(e) for e in evidence):
        return {"schema": SCHEMA, "result": "unmeasurable", "rc": 2, "why": "the evidence is empty",
                "items": len(counted), "covered": [], "uncovered": []}
    ev_norm = normalize("\n".join(evidence))
    ev_words = set(_WORD.findall(ev_norm))
    cov, unc = [], []
    for it in counted:
        via = _covered(it, ev_norm, ev_words)
        if via:
            cov.append({"id": it["id"], "via": via})
        else:
            unc.append({"id": it["id"], "text": it["text"][:80]})
    ok = not unc
    return {"schema": SCHEMA, "result": "pass" if ok else "fail", "rc": 0 if ok else 1, "items": len(counted),
            "covered": cov, "uncovered": unc, "why": "" if ok else "%d of %d items have no evidence" % (len(unc), len(counted))}


# ------------------------------------------------------------------------------------------------ CLI

def _read(path: str) -> str:
    if path == "-":
        data = sys.stdin.buffer.read(MAX_BYTES + 1)
    else:
        try:
            with open(path, "rb") as fh:
                data = fh.read(MAX_BYTES + 1)
        except OSError as exc:
            raise SpecUnmeasurable("%s unreadable (%s)" % (path, type(exc).__name__))
    if len(data) > MAX_BYTES:
        raise SpecUnmeasurable("%s is larger than %d bytes" % (path, MAX_BYTES))
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise SpecUnmeasurable("%s is not UTF-8 text" % path)
    if not text.strip():
        raise SpecUnmeasurable("%s is empty" % path)
    return text


def _dump(doc: Dict[str, Any]) -> str:
    return json.dumps(doc, sort_keys=True, ensure_ascii=False, separators=(",", ": "), indent=1) + "\n"


def prescription_for(doc: Dict[str, Any], spec: str = "SPEC.md", evidence: Sequence[str] = ()) -> Dict[str, Any]:
    from incierge import prescription as rx

    ev = " ".join(str(e) for e in evidence[:2]) or "EVIDENCE"
    repro = "incierge spec coverage --spec %s --evidence %s" % (spec, ev)
    if len(repro) > rx.MAX_REPRO:
        repro = "incierge spec coverage --spec <spec> --evidence <evidence>"
    rc = int(doc.get("rc", 2))
    if rc == 0:
        return rx.make("pass", 0, next_step="none: every requirement and acceptance item has evidence")
    if rc == 1:
        return rx.make("fail", 1, "spec.coverage", repro, [u["id"] for u in doc.get("uncovered", [])],
                       "add evidence (a test, a receipt or a diff) that names each listed item id, then re-run the repro")
    return rx.make("unmeasurable", 2, "spec.coverage", repro, None,
                   "make the spec and evidence readable (%s), then re-run the repro" % (doc.get("why") or "see why"))


def run_cli(args) -> int:
    """`incierge spec decompose|coverage`. rc 0 pass, 1 fail (uncovered item), 2 unmeasurable."""
    action = args.action

    def out(doc: Dict[str, Any], human: str) -> None:
        if getattr(args, "prescription", False):
            sys.stdout.write(json.dumps(prescription_for(doc, getattr(args, "spec", None) or "SPEC.md",
                                                         getattr(args, "evidence", None) or ()), sort_keys=True) + "\n")
        elif getattr(args, "json", False) or action == "decompose":
            sys.stdout.write(_dump(doc))
        else:
            sys.stdout.write(human)

    def unmeasurable(why: str) -> int:
        sys.stderr.write("spec: unmeasurable: %s\n" % why)
        doc = {"schema": SCHEMA, "result": "unmeasurable", "rc": 2, "why": why, "items": 0, "covered": [], "uncovered": []}
        out(doc, "unmeasurable: %s\n" % why)
        return 2

    try:
        if action == "decompose":
            if not args.file:
                raise SpecUnmeasurable("--file is required (use - for stdin)")
            doc = decompose(_read(args.file))
            if not doc["items"]:
                raise SpecUnmeasurable("the spec yields no item")
            doc = dict(doc, result="pass", rc=0)
            out(doc, "")
            return 0
        if not args.spec or not args.evidence:
            raise SpecUnmeasurable("--spec and --evidence are required")
        spec_path = Path(args.spec).resolve() if args.spec != "-" else None
        for e in args.evidence:
            if spec_path is not None and Path(e).resolve() == spec_path:
                raise SpecUnmeasurable("the evidence file is the spec itself")
        doc = coverage(_read(args.spec), [_read(e) for e in args.evidence])
        lines = ["%s: %d item(s), %d uncovered\n" % (doc["result"], doc["items"], len(doc["uncovered"]))]
        lines += ["  uncovered %s %s\n" % (u["id"], u["text"]) for u in doc["uncovered"]]
        if doc["rc"] == 2:
            lines = ["unmeasurable: %s\n" % doc["why"]]
        out(doc, "".join(lines))
        return int(doc["rc"])
    except SpecUnmeasurable as exc:
        return unmeasurable(str(exc))
