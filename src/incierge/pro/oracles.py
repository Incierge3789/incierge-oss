#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: LicenseRef-FSL-1.1-Apache-2.0
# Licensed under the Functional Source License, Version 1.1, Apache 2.0 Future License
# (FSL-1.1-Apache-2.0). See LICENSE-FSL in this directory.
"""Pro: the deterministic oracle stage of the patch quarantine (``incierge quarantine check --oracles``).

The product declares invariants in ``incierge.oracles.json`` at the repository root::

    {"oracles": [
      {"id": "ORC-slug-idempotent", "kind": "idempotence", "paths": ["src/slug.py"],
       "fn": "slug:slugify", "input": "Hello  World"},
      {"id": "ORC-codec-roundtrip", "kind": "roundtrip", "paths": ["src/codec.py"],
       "forward": "codec:encode", "inverse": "codec:decode", "input": {"$bytes": "00ff10a5"}}]}

Kinds (all LLM-free): ``determinism``, ``idempotence``, ``order_invariance``, ``roundtrip`` (the *invariance* family),
``conservation`` (numbers, dates, amounts and identifiers of a text survive a summary / appear in an extraction) and
``metamorphic`` (the output does not change under whitespace / line-ending / case-of-markup perturbations). Targets are
``"module:attr"``; JSON inputs are decoded, ``{"$bytes": "<hex>"}`` becomes bytes, ``"splat": true`` calls
``fn(*input["args"], **input["kwargs"])``.

Each selected declaration (one whose ``paths`` globs match a changed path) runs on the BASE tree and on the PATCHED
tree, each in a child interpreter whose oracle code is this file (never the patched tree's), and yields one item of
kind ``oracle``:

    pass          the invariant holds after the patch (and, for ``"preserve": true``, the output equals the base's)
    fail          it is violated after the patch, or a ``preserve`` output changed
    unmeasurable  it could not be run: the target did not import / raised, the run timed out, the check was vacuous
                  (nothing to permute / compare / conserve), or the base tree is missing where ``preserve`` needs it.
                  NEVER a pass.

A patch can ADD declarations; a declaration id the base tree already has keeps the base's definition, so a patch cannot
weaken the oracle that judges it. Nothing is declared -> one ``unmeasurable`` item: 0 oracles is not a pass.
Zero model calls: the children run with the model credentials removed.
"""
from __future__ import annotations

import argparse
import copy
import fnmatch
import hashlib
import importlib
import json
import os
import random
import re
import sys
import unicodedata
from pathlib import Path
from typing import Callable, Dict, List, Optional

DECLARATION = "incierge.oracles.json"
KINDS = ("determinism", "idempotence", "order_invariance", "roundtrip", "conservation", "metamorphic")
HELD, VIOLATED, ERROR = "held", "violated", "error"


# ------------------------------------------------------------------ the oracles (run inside one tree, in the child)

def _decode(v):
    """JSON input -> python: {"$bytes": hex} becomes bytes, recursively."""
    if isinstance(v, dict):
        if set(v) == {"$bytes"}:
            return bytes.fromhex(str(v["$bytes"]))
        return {k: _decode(x) for k, x in v.items()}
    if isinstance(v, list):
        return [_decode(x) for x in v]
    return v


def _resolve(target: str) -> Callable:
    mod_name, _, attr = str(target).partition(":")
    if not mod_name or not attr:
        raise ValueError("target %r must be 'module:attr'" % (target,))
    obj = importlib.import_module(mod_name)
    for part in attr.split("."):
        obj = getattr(obj, part)
    if not callable(obj):
        raise TypeError("%s is not callable" % target)
    return obj


def _digest(value) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, default=str, ensure_ascii=False).encode("utf-8")).hexdigest()


def _wrap(fn: Callable, splat: bool) -> Callable:
    if not splat:
        return fn
    return lambda x: fn(*x.get("args", []), **x.get("kwargs", {}))


def check_determinism(fn: Callable, x, runs: int = 3):
    hashes = [_digest(fn(copy.deepcopy(x))) for _ in range(runs)]
    return len(set(hashes)) == 1, [] if len(set(hashes)) == 1 else ["identical input gave diverging outputs across %d runs" % runs]


def check_idempotence(fn: Callable, x):
    r1, r2 = fn(copy.deepcopy(x)), fn(copy.deepcopy(x))
    violations = []
    if r1 != r2:
        violations.append("repeated execution on identical input produced differing results")
    try:
        composed = fn(copy.deepcopy(r1))
    except Exception:  # noqa: BLE001 - a type-changing function has no f(f(x)); only the repeat check applies
        composed = r1
    if composed != r1:
        violations.append("f(f(x)) differs from f(x)")
    return not violations, violations


def check_order_invariance(fn: Callable, items: list, permutations: int = 3):
    """(held, violations, permutations_that_differed)"""
    base = fn(copy.deepcopy(items))
    rng = random.Random(42)
    violations, differed = [], 0

    def same(a, b):
        if isinstance(a, list) and isinstance(b, list):
            return sorted(str(v) for v in a) == sorted(str(v) for v in b)
        return a == b

    for i in range(permutations):
        shuffled = list(items)
        rng.shuffle(shuffled)
        if shuffled == items:
            continue
        differed += 1
        if not same(base, fn(shuffled)):
            violations.append("permutation #%d produced a differing output" % (i + 1))
    return not violations, violations, differed


def check_roundtrip(fwd: Callable, inv: Callable, x):
    restored = inv(fwd(copy.deepcopy(x)))
    return restored == x, [] if restored == x else ["inverse(forward(x)) does not equal x"]


_NUM = re.compile(r"\d[\d,]*(?:\.\d+)?")
_DATE = re.compile(r"\b\d{4}-\d{2}-\d{2}\b")
_IDENT = re.compile(r"\b(?:[A-Z][a-z]+(?:[A-Z][A-Za-z0-9]*)+|[A-Z]{2,}[A-Z0-9_-]*\d[A-Z0-9_-]*|[A-Z]+-\d+)\b")


def _norm_text(text: str) -> str:
    t = unicodedata.normalize("NFKC", str(text))
    t = re.sub(r"(?<=\d),(?=\d)", "", t)
    return re.sub(r"\s+", " ", t).strip()


def conserved_quantities(text: str) -> List[str]:
    """Numbers, ISO dates and identifiers (CamelCase, TICKET-123, ABC_1) that a faithful summary keeps."""
    t = _norm_text(text)
    found = set(_DATE.findall(t))
    found.update(n.rstrip(".,") for n in _NUM.findall(t))
    found.update(_IDENT.findall(t))
    return sorted(f for f in found if f)


def check_conservation(text: str, produced, target: str, required_coverage: float):
    """(held, violations, total_conserved_items). summary: >= required_coverage of the text's conserved quantities
    appear in the output. extraction: every string value of the output appears in the text."""
    src = _norm_text(text)
    if target == "extraction":
        values = [str(v) for v in (produced.values() if isinstance(produced, dict) else produced if isinstance(produced, list) else [produced])
                  if isinstance(v, (str, int, float)) and str(v).strip()]
        missing = [v for v in values if _norm_text(v) not in src]
        return not missing, ["not in the source text: %s" % m for m in missing[:8]], len(values)
    quantities = conserved_quantities(text)
    out = _norm_text(produced if isinstance(produced, str) else json.dumps(produced, ensure_ascii=False))
    missing = [q for q in quantities if q not in out]
    coverage = 1.0 if not quantities else (len(quantities) - len(missing)) / float(len(quantities))
    return coverage >= required_coverage, ["missing: %s" % m for m in missing[:8]], len(quantities)


def perturbations(text: str) -> Dict[str, str]:
    """Meaning-preserving perturbations that change the text: line endings, trailing blanks, indentation tabs,
    full-width forms of ASCII letters and digits."""
    full = "".join(chr(ord(c) + 0xFEE0) if ("!" <= c <= "~") and (c.isalnum()) else c for c in text)
    cand = {"crlf": text.replace("\n", "\r\n"), "trailing_blanks": re.sub(r"(?m)$", "  ", text),
            "double_newlines": text.replace("\n", "\n\n"), "tabs": text.replace("    ", "\t"),
            "fullwidth": full}
    return {k: v for k, v in cand.items() if v != text}


def check_metamorphic(fn: Callable, text: str):
    """(held, violations, perturbations_that_changed_the_text). Outputs are compared after NFKC + whitespace folding."""
    first = fn(text)
    base = _norm_text(first if isinstance(first, str) else json.dumps(first, ensure_ascii=False, sort_keys=True))
    suite = perturbations(text)
    violations = []
    for name, variant in suite.items():
        out = fn(variant)
        got = _norm_text(out if isinstance(out, str) else json.dumps(out, ensure_ascii=False, sort_keys=True))
        if got != base:
            violations.append("output changed under the %s perturbation" % name)
    return not violations, violations, len(suite)


def _fold(spec: dict, held: bool, violations, output) -> dict:
    return {"id": spec.get("id"), "state": HELD if held else VIOLATED, "why": "",
            "violations": [str(v)[:200] for v in violations], "digest": _digest(output)}


def _err(spec: dict, why: str) -> dict:
    return {"id": spec.get("id"), "state": ERROR, "why": why, "violations": [], "digest": ""}


def run_one(spec: dict) -> dict:
    """One declared oracle in this process: {id, state: held|violated|error, violations, digest, why}."""
    kind = spec.get("kind")
    if kind not in KINDS:
        return _err(spec, "unknown oracle kind %r" % (kind,))
    try:
        for p in spec.get("pythonpath") or []:
            sys.path.insert(0, str(Path.cwd() / p))
        splat = bool(spec.get("splat"))
        if kind == "roundtrip":
            fwd, inv = _wrap(_resolve(spec["forward"]), splat), _wrap(_resolve(spec["inverse"]), splat)
            x = _decode(spec["input"])
            held, violations = check_roundtrip(fwd, inv, x)
            return _fold(spec, held, violations, fwd(copy.deepcopy(x)))
        fn = _wrap(_resolve(spec["fn"]), splat)
        if kind == "order_invariance":
            items = _decode(spec["items"])
            if not isinstance(items, list) or len(items) < 3:
                return _err(spec, "order invariance needs at least 3 items: nothing to permute")
            held, violations, differed = check_order_invariance(fn, items)
            if differed == 0:
                return _err(spec, "no permutation differed from the base order: the check was vacuous")
            return _fold(spec, held, violations, fn(list(items)))
        if kind == "conservation":
            text = str(spec["text"])
            produced = fn(text)
            held, violations, total = check_conservation(text, produced, str(spec.get("target") or "summary"),
                                                         float(spec.get("required_coverage", 0.8)))
            if total == 0:
                return _err(spec, "the text holds no conserved quantity: the check was vacuous")
            return _fold(spec, held, violations, produced)
        if kind == "metamorphic":
            text = str(spec["text"])
            held, violations, changed = check_metamorphic(fn, text)
            if changed == 0:
                return _err(spec, "no perturbation changed the text: the check was vacuous")
            return _fold(spec, held, violations, fn(text))
        x = _decode(spec["input"])
        if kind == "determinism":
            held, violations = check_determinism(fn, x)
            return _fold(spec, held, violations, fn(copy.deepcopy(x)))
        held, violations = check_idempotence(fn, x)
        return _fold(spec, held, violations, fn(copy.deepcopy(x)))
    except Exception as exc:  # noqa: BLE001 - an oracle that cannot run is `error` -> unmeasurable, said
        print("[incierge.pro.oracles] %s: %s: %s" % (spec.get("id"), type(exc).__name__, exc), file=sys.stderr)
        return _err(spec, "%s: %s" % (type(exc).__name__, str(exc)[:160]))


def child_main(argv=None) -> int:
    """The child: ``oracles.py run --root R --specs-file F`` runs the specs inside tree R and prints a JSON list."""
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--root", required=True)
    r.add_argument("--specs-file", required=True)
    a = ap.parse_args(argv)
    root = Path(a.root).resolve()
    os.chdir(str(root))
    sys.path.insert(0, str(root))
    specs = json.loads(Path(a.specs_file).read_text(encoding="utf-8"))
    print(json.dumps([run_one(s) for s in specs], ensure_ascii=False))
    return 0


# ------------------------------------------------------------------ the parent (judges before vs after)

def read_declaration(tree: Path) -> Optional[dict]:
    """The tree's declaration, or None when it has none / it is unreadable (said on stderr)."""
    p = Path(tree) / DECLARATION
    if not p.is_file():
        return None
    try:
        doc = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        print("[incierge.pro.oracles] %s unreadable (%s)" % (p, type(exc).__name__), file=sys.stderr)
        return None
    return doc if isinstance(doc, dict) else None


def select_specs(base_decl: Optional[dict], tree_decl: Optional[dict], changed: List[str]) -> dict:
    """{declared, specs}: the declared oracles whose ``paths`` a changed path matches. The base declaration's spec wins
    over the patched tree's for the same id (a patch cannot weaken an oracle); the patch may add new ids."""
    by_id: Dict[str, dict] = {}
    for decl in (tree_decl, base_decl):  # base last: it overrides
        for s in (decl or {}).get("oracles") or []:
            if isinstance(s, dict) and s.get("id"):
                by_id[str(s["id"])] = s
    chosen = [s for s in by_id.values()
              if any(fnmatch.fnmatch(p, pat) for p in changed for pat in (s.get("paths") or []))]
    return {"declared": len(by_id), "specs": sorted(chosen, key=lambda s: str(s["id"]))}


def after_violated(res: Optional[dict]) -> bool:
    """Named predicate: the invariant is violated on the patched tree."""
    return bool(res) and res.get("state") == VIOLATED


def output_changed(before: Optional[dict], after: Optional[dict]) -> bool:
    """Named predicate: both trees ran and their outputs differ (the ``preserve`` relation is broken)."""
    return bool(before) and bool(after) and before.get("state") != ERROR and after.get("state") != ERROR \
        and before.get("digest") != after.get("digest")


def judge(spec: dict, before: Optional[dict], after: Optional[dict]) -> dict:
    """One ``oracle`` item from the base-tree and patched-tree results of a spec."""
    sid = str(spec.get("id"))
    b_state = (before or {}).get("state", "absent")
    item = {"kind": "oracle", "id": sid, "oracle_kind": spec.get("kind"), "before": b_state,
            "after": (after or {}).get("state", "absent")}
    if after is None or after.get("state") == ERROR:
        item.update(result="unmeasurable", why=str((after or {}).get("why") or "the oracle did not run on the patched tree")[:200])
    elif after_violated(after):
        tag = "regression (held before)" if b_state == HELD else "violated before as well (%s)" % b_state
        item.update(result="fail", why="%s: %s" % (tag, "; ".join(after.get("violations") or ["invariant violated"])[:180]))
    elif spec.get("preserve") and (before is None or before.get("state") == ERROR):
        item.update(result="unmeasurable", why="preserve needs the base tree's output, which could not be read: "
                                              + str((before or {}).get("why") or "no base result")[:140])
    elif spec.get("preserve") and output_changed(before, after):
        item.update(result="fail", why="the output differs from the base tree's (preserve)")
    else:
        item.update(result="pass", why="")
    return item


def _child(tail: List[str], cwd: Path, runner, env: dict, timeout: float):
    rc, out, err = runner([sys.executable, "-B", str(Path(__file__).resolve()), *tail], str(cwd), env, timeout)
    if rc != 0:
        return None, "child exit %s: %s" % (rc, (err or out or "")[-160:])
    lines = (out or "").strip().splitlines()
    try:
        rows = json.loads(lines[-1])
    except (ValueError, IndexError) as exc:
        return None, "child output unreadable (%s); an unreadable result is not read as 0 findings" % type(exc).__name__
    if not isinstance(rows, list):
        return None, "child output is not a list"
    return {str(r.get("id")): r for r in rows}, ""


def run_stage(specs: List[dict], base_tree: Optional[Path], tree: Path, work: Path, *, runner, env: dict,
              timeout: float) -> List[dict]:
    """The ``oracle`` items of ``specs`` judged on base_tree (before) and tree (after)."""
    if not specs:
        return []
    work.mkdir(parents=True, exist_ok=True)
    sf = work / "oracle_specs.json"
    sf.write_text(json.dumps(specs, ensure_ascii=False), encoding="utf-8")
    after, why_a = _child(["run", "--root", str(tree), "--specs-file", str(sf)], tree, runner, env, timeout)
    before, why_b = (None, "no base tree")
    if base_tree is not None:
        before, why_b = _child(["run", "--root", str(base_tree), "--specs-file", str(sf)], base_tree, runner, env, timeout)
    items = []
    for s in specs:
        sid = str(s["id"])
        a = (after or {}).get(sid) if after is not None else {"id": sid, "state": ERROR, "why": why_a}
        b = (before or {}).get(sid) if before is not None else {"id": sid, "state": ERROR, "why": why_b}
        if a is None:
            a = {"id": sid, "state": ERROR, "why": "the child returned no row for this oracle"}
        items.append(judge(s, b, a))
    return items


def oracle_stage(*, repo, tree, base_tree, base, changed, doc, timeout, runner=None) -> List[dict]:
    """The stage hook of ``incierge.quarantine.quarantine_check``: items of kind ``oracle`` for the declared oracles the
    change touches. Nothing declared = one unmeasurable item; declared but none touched = no item (said in the doc)."""
    from incierge import quarantine as q

    stage = doc.setdefault("oracle_stage", {"requested": True, "declared": 0, "selected": 0})
    rc, _, err = q._git(repo, "worktree", "add", "-q", "--detach", str(base_tree), base)
    if rc != 0:
        return [q._unmeasurable_item("oracle", "(base tree)", "the base tree for the oracle stage was not created: %s" % err.strip()[:140])]
    sel = select_specs(read_declaration(base_tree), read_declaration(tree), changed)
    stage["declared"], stage["selected"] = sel["declared"], len(sel["specs"])
    if not sel["declared"]:
        return [q._unmeasurable_item("oracle", "(declaration)",
                                     "--oracles was requested but no oracle is declared (%s): 0 oracles is not a pass" % DECLARATION)]
    return run_stage(sel["specs"], base_tree, tree, base_tree.parent / "oracles", runner=runner or q.default_runner,
                     env=q.model_free_env(), timeout=timeout)


if __name__ == "__main__":
    sys.exit(child_main())
