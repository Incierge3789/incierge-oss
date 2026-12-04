#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: Apache-2.0
"""incierge.loop.slice_worker - the direct slice executor.

Takes ONE signed slice-dispatch token (``incierge.loop.engine.slice_dispatch`` issues them) and carries the slice out:

1. verifies the token (HMAC signature, expiry, stage ``build``);
2. creates an isolated ``git worktree add --detach`` on the base commit, so the main checkout is never touched;
3. runs the first runner of the fallback order that exits 0 (a runner is a command template of your own choosing, one
   per name in ``RUNNERS``, read from ``INCIERGE_RUNNER_<NAME>``; ``{prompt_file}`` and ``{worktree}`` are filled in);
4. refuses the slice when the runner changed any path outside the token's ``write_files`` (the write set is the
   authorization; an out-of-scope change is discarded, never committed);
5. runs the verify command in the worktree: exit 0 with at least one test run is the pass, anything that ran no test is
   ``unmeasurable`` (0 tests is not a pass);
6. commits the slice on its own branch and, with ``--land``, fast-forwards the base branch (only when the main checkout
   is clean and on that branch). Without ``--land`` the branch is the result and nothing moves.

Every run appends one JSON line to ``$INCIERGE_HOME/logs/slice_runs.jsonl`` (default ``~/.incierge``). No model is
called by this module itself: a runner is an external command you configure, and it is the only thing that may call one.

Exit codes of the CLI (``incierge slice run``): 0 landed / ready, 1 refused or verify failed, 2 unmeasurable.

This is the single-machine executor. Cross-machine fleet scheduling and relays are not part of it.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Callable, Dict, List, Optional, Sequence, Tuple

from incierge import quarantine as q
from incierge.loop.engine import SliceDispatchToken, verify_dispatch_token

SCHEMA = "incierge.slice_run.v1"
RUNNERS = ("claude", "codex", "cursor", "agy", "muse", "gemma")
RC_OK, RC_REFUSED, RC_UNMEASURABLE = 0, 1, 2
RUNNER_TIMEOUT_S = 1800.0
VERIFY_TIMEOUT_S = 600.0


def rel_path(p) -> str:
    """A repository-relative path: surrounding blanks and any leading ``./`` removed, nothing else. (``str.lstrip('./')``
    strips *characters*: ``.github/x`` became ``github/x`` and a dotfile write set named a path that does not exist.)"""
    s = str(p or "").strip()
    while s.startswith("./"):
        s = s[2:]
    return s


def ordered_fallback_runners(primary_runner: str, fallback_runners: Optional[Sequence[str]] = None) -> List[str]:
    """``primary`` first, then ``fallback_runners`` (default: ``RUNNERS`` order), each runner once."""
    primary = str(primary_runner or "claude").strip() or "claude"
    if primary not in RUNNERS:
        raise ValueError("unsupported slice runner: %r" % (primary,))
    seen: List[str] = [primary]
    source = list(fallback_runners) if fallback_runners is not None else list(RUNNERS)
    for r in source:
        rs = str(r or "").strip()
        if rs in RUNNERS and rs not in seen:
            seen.append(rs)
    for r in RUNNERS:
        if r not in seen:
            seen.append(r)
    return seen


def in_write_set(path: str, write_files: Sequence[str]) -> bool:
    """Named predicate: ``path`` is one of the write files, or lies under a write entry that names a directory."""
    clean = rel_path(path)
    for a in (rel_path(w) for w in write_files):
        if not a:
            continue
        if clean == a or (a.endswith("/") and clean.startswith(a)) or clean.startswith(a.rstrip("/") + "/"):
            return True
    return False


def load_token(raw) -> SliceDispatchToken:
    """A SliceDispatchToken from a dict, a JSON string or a path to a JSON file (one token object, or a dispatch plan
    whose ``dispatched`` list holds exactly one)."""
    if isinstance(raw, SliceDispatchToken):
        return raw
    doc = raw
    if not isinstance(raw, dict):
        text = str(raw or "").strip()
        if not text:
            raise ValueError("empty slice dispatch token")
        if not text.startswith("{") and Path(text).is_file():
            text = Path(text).read_text(encoding="utf-8")
        try:
            doc = json.loads(text)
        except ValueError as exc:
            raise ValueError("malformed slice dispatch token JSON: %s" % exc) from exc
    if isinstance(doc, dict) and isinstance(doc.get("dispatched"), list):
        if len(doc["dispatched"]) != 1:
            raise ValueError("a dispatch plan must hold exactly one token to run (got %d)" % len(doc["dispatched"]))
        doc = doc["dispatched"][0]
    try:
        return SliceDispatchToken(
            token_id=str(doc["token_id"]), unit_key=str(doc["unit_key"]), stage=str(doc["stage"]),
            engine_lane=str(doc["engine_lane"]), write_files=[rel_path(f) for f in doc["write_files"]],
            issued_at_epoch=int(doc["issued_at_epoch"]), expires_at_epoch=int(doc["expires_at_epoch"]),
            signature=str(doc["signature"]))
    except (KeyError, TypeError, ValueError) as exc:
        raise ValueError("slice dispatch token is missing or mistyped: %s" % (exc,)) from exc


def runner_command(name: str, env: Optional[Dict[str, str]] = None) -> str:
    """The configured command template of runner ``name`` ('' = none): ``INCIERGE_RUNNER_<NAME>``."""
    return str((env if env is not None else os.environ).get("INCIERGE_RUNNER_%s" % name.upper()) or "").strip()


def _git(repo, *args, timeout: float = 300):
    cp = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, timeout=timeout, check=False)
    return cp.returncode, cp.stdout, cp.stderr


def log_path() -> Path:
    home = os.environ.get("INCIERGE_HOME")
    return (Path(home) if home else Path.home() / ".incierge") / "logs" / "slice_runs.jsonl"


def _record(doc: dict, path: Optional[Path]) -> None:
    p = Path(path) if path else log_path()
    try:
        p.parent.mkdir(parents=True, exist_ok=True)
        with open(str(p), "a", encoding="utf-8") as fh:
            fh.write(json.dumps(doc, ensure_ascii=False, sort_keys=True, default=str) + "\n")
    except OSError as exc:
        print("[incierge.slice_worker] run record not written (%s: %s)" % (type(exc).__name__, exc), file=sys.stderr)


def run_slice(repo, token_raw, *, runner: str = "claude", fallback_runners: Optional[Sequence[str]] = None,
              prompt: str = "", verify_cmd: str = "", base_ref: str = "HEAD", land: bool = False,
              exec_fn: Optional[q.Runner] = None, now_epoch: Optional[int] = None,
              runner_timeout: float = RUNNER_TIMEOUT_S, verify_timeout: float = VERIFY_TIMEOUT_S,
              env: Optional[Dict[str, str]] = None, record_path: Optional[Path] = None,
              keep_worktree: bool = False) -> dict:
    """Carry out one slice. Returns a document with ``state`` (landed / ready / refused / failed / unmeasurable),
    ``rc`` (0 / 1 / 2), ``why`` and the evidence. ``exec_fn(argv, cwd, env, timeout) -> (rc, out, err)`` runs the runner
    and the verify command (injectable)."""
    t0 = time.time()
    repo = Path(os.path.expanduser(str(repo))).resolve()
    doc: dict = {"schema": SCHEMA, "repo": str(repo), "state": "unmeasurable", "rc": RC_UNMEASURABLE, "why": "",
                 "runner": "", "attempts": [], "changed": [], "land": bool(land), "model_calls_by_this_module": 0}

    def done(state: str, rc: int, why: str = "") -> dict:
        doc.update(state=state, rc=rc, why=why or doc["why"], elapsed_s=round(time.time() - t0, 2),
                   ts=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
        _record({k: doc[k] for k in ("schema", "ts", "state", "rc", "why", "runner", "unit_key", "token_id", "branch",
                                      "commit", "changed", "land", "elapsed_s") if k in doc}, record_path)
        return doc

    if not (repo / ".git").exists():
        return done("unmeasurable", RC_UNMEASURABLE, "not measurable: %s is not a git checkout" % repo)
    try:
        token = load_token(token_raw)
    except (ValueError, OSError) as exc:
        return done("refused", RC_REFUSED, "token refused: %s" % exc)
    doc.update(unit_key=token.unit_key, token_id=token.token_id)
    if token.stage != "build":
        return done("refused", RC_REFUSED, "token stage is %r: only a build token carries a write set to execute" % token.stage)
    if not token.write_files:
        return done("refused", RC_REFUSED, "the token names no write file: nothing is authorized")
    verdict = verify_dispatch_token(repo, token, now_epoch=now_epoch)
    if not verdict.get("valid"):
        return done("refused", RC_REFUSED, "token refused: %s" % verdict.get("reason"))
    if not verify_cmd.strip():
        return done("unmeasurable", RC_UNMEASURABLE, "no --verify command was given: a slice that cannot be verified is not landed")
    try:
        order = ordered_fallback_runners(runner, fallback_runners)
    except ValueError as exc:
        return done("refused", RC_REFUSED, str(exc))
    configured = [(n, runner_command(n, env)) for n in order]
    configured = [(n, c) for n, c in configured if c]
    if not configured:
        return done("unmeasurable", RC_UNMEASURABLE,
                    "no runner is configured: set INCIERGE_RUNNER_<NAME> (%s) to a command template" % ", ".join(n.upper() for n in RUNNERS))
    rc, base_sha, err = _git(repo, "rev-parse", "--verify", "%s^{commit}" % base_ref)
    if rc != 0:
        return done("unmeasurable", RC_UNMEASURABLE, "base ref %r is not a commit: %s" % (base_ref, err.strip()[:120]))
    base_sha = base_sha.strip()
    rc, cur_branch, _ = _git(repo, "symbolic-ref", "--quiet", "--short", "HEAD")
    cur_branch = cur_branch.strip() if rc == 0 else ""
    branch = "incierge/slice-%s" % hashlib.sha256(token.token_id.encode("utf-8")).hexdigest()[:12]
    doc.update(branch=branch, base=base_sha)
    work = Path(tempfile.mkdtemp(prefix="incierge-slice-"))
    tree = work / "tree"
    run = exec_fn or q.default_runner
    run_env = dict(os.environ if env is None else env)
    try:
        rc, _, err = _git(repo, "worktree", "add", "-q", "-b", branch, str(tree), base_sha)
        if rc != 0:
            return done("unmeasurable", RC_UNMEASURABLE, "the isolated worktree was not created: %s" % err.strip()[:160])
        prompt_file = work / "prompt.txt"
        prompt_file.write_text(prompt or ("Carry out slice %s. You may change only: %s" % (token.unit_key, ", ".join(token.write_files))),
                               encoding="utf-8")
        ran_ok = False
        for name, template in configured:
            try:
                argv = shlex.split(template.format(prompt_file=str(prompt_file), worktree=str(tree)))
            except (KeyError, IndexError, ValueError) as exc:
                doc["attempts"].append({"runner": name, "result": "unmeasurable", "why": "the command template is unusable (%s)" % exc})
                continue
            rrc, _out, rerr = run(argv, str(tree), run_env, runner_timeout)
            ok = rrc == 0
            doc["attempts"].append({"runner": name, "rc": rrc, "result": "pass" if ok else "fail",
                                    "why": "" if ok else (rerr or "")[-160:]})
            if ok:
                doc["runner"], ran_ok = name, True
                break
        if not ran_ok:
            return done("failed", RC_REFUSED, "no runner finished the slice (%d tried)" % len(doc["attempts"]))
        _git(tree, "add", "-A")
        rc, names, _ = _git(tree, "diff", "--cached", "--name-only")
        changed = [n for n in names.splitlines() if n.strip()]
        doc["changed"] = changed
        if rc != 0 or not changed:
            return done("unmeasurable", RC_UNMEASURABLE, "the runner changed no path: an empty slice is not a pass")
        outside = [p for p in changed if not in_write_set(p, token.write_files)]
        if outside:
            doc["out_of_scope"] = outside
            return done("refused", RC_REFUSED, "the runner changed %d path(s) outside the token's write set: %s"
                        % (len(outside), ", ".join(outside[:5])))
        item = q.run_check(verify_cmd, str(tree), runner=run, timeout=verify_timeout)
        doc["verify"] = {k: item.get(k) for k in ("result", "why", "rc")}
        if item["result"] == "unmeasurable":
            return done("unmeasurable", RC_UNMEASURABLE, "verify could not be measured: %s" % item["why"])
        if item["result"] != "pass":
            return done("failed", RC_REFUSED, "verify failed: %s" % item["why"])
        rc, _, err = _git(tree, "-c", "user.name=incierge-slice", "-c", "user.email=slice@localhost", "commit", "-q", "-m",
                          "slice %s (%s)" % (token.unit_key, token.token_id))
        if rc != 0:
            return done("unmeasurable", RC_UNMEASURABLE, "the slice commit failed: %s" % err.strip()[:160])
        doc["commit"] = _git(tree, "rev-parse", "HEAD")[1].strip()
        if not land:
            return done("ready", RC_OK, "the slice is on branch %s; nothing was landed" % branch)
        if not cur_branch:
            return done("refused", RC_REFUSED, "--land needs the main checkout on a branch (it is detached)")
        if _git(repo, "status", "--porcelain", "--untracked-files=no")[1].strip():
            return done("refused", RC_REFUSED, "--land refused: the main checkout has uncommitted changes")
        if _git(repo, "rev-parse", "HEAD")[1].strip() != base_sha:
            return done("refused", RC_REFUSED, "--land refused: the main checkout moved since the base commit")
        rc, _, err = _git(repo, "merge", "--ff-only", "-q", branch)
        if rc != 0:
            return done("refused", RC_REFUSED, "--land refused: not a fast-forward (%s)" % err.strip()[:120])
        return done("landed", RC_OK, "fast-forwarded %s to %s" % (cur_branch, doc["commit"][:12]))
    except (OSError, subprocess.SubprocessError) as exc:
        return done("unmeasurable", RC_UNMEASURABLE, "not measurable: %s: %s" % (type(exc).__name__, exc))
    finally:
        if not keep_worktree:
            _git(repo, "worktree", "remove", "--force", str(tree), timeout=120)
            _git(repo, "worktree", "prune")
            if doc.get("state") in ("refused", "failed", "unmeasurable"):
                _git(repo, "branch", "-D", branch)
            shutil.rmtree(str(work), ignore_errors=True)


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(prog="incierge slice run", description=__doc__.split("\n")[0])
    ap.add_argument("--repo", default=".")
    ap.add_argument("--token-file", required=True, help="a slice-dispatch token (or a dispatch plan with one token), JSON")
    ap.add_argument("--runner", default="claude", choices=RUNNERS)
    ap.add_argument("--fallback-runners", default="", help="comma-separated runner names tried after --runner")
    ap.add_argument("--prompt-file", default="")
    ap.add_argument("--verify", default="", help="the verify command, run in the worktree (exit 0 with tests run = pass)")
    ap.add_argument("--base", default="HEAD")
    ap.add_argument("--land", action="store_true", help="fast-forward the current branch to the slice when verified")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    prompt = ""
    if a.prompt_file:
        try:
            prompt = Path(a.prompt_file).read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            print("incierge slice: prompt file unreadable (%s)" % type(exc).__name__, file=sys.stderr)
            return RC_UNMEASURABLE
    fb = [x for x in a.fallback_runners.split(",") if x.strip()] or None
    doc = run_slice(a.repo, a.token_file, runner=a.runner, fallback_runners=fb, prompt=prompt, verify_cmd=a.verify,
                    base_ref=a.base, land=a.land)
    print(json.dumps(doc, ensure_ascii=False, indent=None if a.json else 1, default=str))
    return int(doc["rc"])


if __name__ == "__main__":
    sys.exit(main())
