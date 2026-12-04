#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: Apache-2.0
"""incierge.rollback - the one-shot, model-free rollback reflex.

``incierge rollback --repo PATH --known-good REF --probe "CMD" [--dry-run] [--json]``

Runs the probe in the working tree. When the probe is healthy nothing happens. When it fails, the working tree is
returned to the known-good commit (git only, no model, no network) and the probe runs again to confirm the recovery.

Safety, in this order: uncommitted work is never thrown away. Every changed / untracked file is first copied to a
backup directory together with its diff; ``git reset --keep`` then moves HEAD and keeps local changes (git refuses it
when a changed file differs between HEAD and the target); only when git refuses, the changes are put on a stash
(``stash push -u``, kept in the stash list, never dropped) and the reset runs. A repository in the middle of a merge,
rebase, cherry-pick or revert is refused (``unmeasurable``) and left as it is.

Exit codes:
    0  the probe is healthy (no action)
    1  the probe fails and nothing could restore it: it still fails after the rollback, the rollback failed, the
       working tree is already at the known-good commit, or (--dry-run) a rollback would be performed
    2  unmeasurable: the probe could not run (command missing, timeout, a model runner refused), the known-good ref
       is not a commit, or the repository is not in a state that can be switched. An instrument that could not
       run is never read as a failure, so nothing is rolled back.
    3  the probe failed, the working tree was returned to the known-good commit, and the probe passes again

The state directory is ``$INCIERGE_HOME`` (default ``~/.incierge``).
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import time
from pathlib import Path
from typing import Optional

from incierge import quarantine as q

SCHEMA = "incierge.rollback.v1"
auto_publish = False  # nothing here sends anything outside the machine
PROBE_TIMEOUT_S = 120.0

RC_HEALTHY, RC_FAILED, RC_UNMEASURABLE, RC_RECOVERED = 0, 1, 2, 3
_SHA = re.compile(r"[0-9a-f]{40}")
_IN_PROGRESS = ("MERGE_HEAD", "CHERRY_PICK_HEAD", "REVERT_HEAD", "rebase-merge", "rebase-apply")


def incierge_home() -> Path:
    """``$INCIERGE_HOME``, else ``~/.incierge`` (never a fixed absolute path)."""
    env = os.environ.get("INCIERGE_HOME")
    return Path(env) if env else Path.home() / ".incierge"


def _git(repo, *args, timeout: float = 120):
    cp = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, timeout=timeout, check=False)
    return cp.returncode, cp.stdout, cp.stderr


def head_of(repo) -> str:
    rc, out, _ = _git(repo, "rev-parse", "HEAD")
    return out.strip() if rc == 0 and _SHA.fullmatch(out.strip()) else ""


def resolve_commit(repo, ref: str) -> str:
    """The full sha of ``ref`` or '' (not a commit)."""
    rc, out, _ = _git(repo, "rev-parse", "--verify", "--quiet", "%s^{commit}" % ref)
    return out.strip() if rc == 0 and _SHA.fullmatch(out.strip()) else ""


def operation_in_progress(repo) -> str:
    """The name of a merge / rebase / cherry-pick / revert in progress ('' = none)."""
    rc, out, _ = _git(repo, "rev-parse", "--git-dir")
    if rc != 0:
        return "unknown (git dir unreadable)"
    gd = Path(out.strip())
    gd = gd if gd.is_absolute() else Path(repo) / gd
    for name in _IN_PROGRESS:
        if (gd / name).exists():
            return name
    return ""


def run_probe(command: str, cwd, *, runner=None, timeout: float = PROBE_TIMEOUT_S) -> dict:
    """The probe as one quarantine check item: result pass / fail / unmeasurable (model runner refused, not started)."""
    item = q.run_check(command, str(cwd), runner=runner, timeout=timeout)
    return {"result": item["result"], "why": item.get("why", ""), "rc": item.get("rc"), "tail": item.get("tail", "")}


def git_switch(repo, commit: str, *, backup_root: Optional[Path] = None) -> dict:
    """Put the checkout on ``commit`` without destroying uncommitted work. Returns
    ``{ok, head_before, head, preserved, backup, stash}``."""
    repo = Path(repo)
    before = head_of(repo)
    rc, _, err = _git(repo, "cat-file", "-e", "%s^{commit}" % commit)
    if rc != 0:
        return {"ok": False, "head_before": before,
                "error": "%s is not a commit of %s: %s" % (commit[:12], repo, err.strip()[:120])}
    rc, out, err = _git(repo, "status", "--porcelain=v1", "-z", "--untracked-files=all")
    if rc != 0:
        return {"ok": False, "head_before": before, "error": "status unreadable: %s" % err.strip()[:120]}
    dirty = []
    for ent in out.split("\0"):
        if len(ent) > 3:
            dirty.append(ent[3:])
    root = Path(backup_root) if backup_root else incierge_home() / "state" / "rollback_backups"
    bk = root / ("%s-%s" % (time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()), before[:8]))
    if dirty:
        bk.mkdir(parents=True, exist_ok=True)
        for rel in dirty:
            src = repo / rel
            if src.is_file() and not src.is_symlink():
                dst = bk / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(str(src), str(dst))
        _, patch, _ = q.git_diff_text(repo, "HEAD")
        q.write_patch(bk / "uncommitted.patch", patch)   # byte for byte, so the backup applies again
    stash = ""
    rc, _, err = _git(repo, "reset", "--keep", commit)
    if rc != 0:
        # The stash list is shared with every worktree: the entry is found again by its unique tag and named by its
        # commit sha, never by a position such as stash@{0} that another session may shift.
        tag = "incierge-rollback %s %s-%s" % (before[:12], os.getpid(), time.time_ns())
        rc2, _, err2 = _git(repo, "stash", "push", "-u", "-m", tag)
        listing = _git(repo, "stash", "list", "--format=%H %gs")[1] if rc2 == 0 else ""
        stash = next((ln.split(" ", 1)[0] for ln in listing.splitlines() if ln.endswith(tag)), "")
        if rc2 != 0 or not stash:
            return {"ok": False, "head_before": before, "preserved": dirty, "backup": str(bk) if dirty else "",
                    "error": "reset --keep refused (%s) and the stash failed or cannot be found again (%s): "
                             "nothing moved" % (err.strip()[:100], err2.strip()[:100])}
        rc, _, err = _git(repo, "reset", "--hard", commit)
        if rc != 0:
            return {"ok": False, "head_before": before, "preserved": dirty, "stash": stash,
                    "error": "reset failed after the stash: %s" % err.strip()[:120]}
    head = head_of(repo)
    out_doc = {"ok": head == commit, "head_before": before, "head": head, "preserved": dirty,
               "backup": str(bk) if dirty else "", "stash": stash}
    if head != commit:
        out_doc["error"] = "HEAD is %s, not %s" % (head[:12], commit[:12])
    return out_doc


def rollback(repo, *, known_good: str, probe: str, dry_run: bool = False, runner=None,
             probe_timeout: float = PROBE_TIMEOUT_S, backup_root: Optional[Path] = None) -> dict:
    """The reflex's one decision. Returns a document with ``state`` (ok / recovered / failed / would_roll_back /
    unmeasurable), ``action`` and ``rc`` (see the module docstring)."""
    repo = Path(os.path.expanduser(str(repo)))
    doc: dict = {"schema": SCHEMA, "repo": str(repo), "model_calls": 0, "auto_publish": auto_publish,
                 "dry_run": bool(dry_run), "state": "unmeasurable", "action": "none", "rc": RC_UNMEASURABLE, "why": ""}

    def done(state: str, rc: int, action: str = "none", why: str = "") -> dict:
        doc.update(state=state, rc=rc, action=action, why=why or doc["why"])
        return doc

    if not (repo / ".git").exists():
        return done("unmeasurable", RC_UNMEASURABLE, why="not measurable: %s is not a git checkout" % repo)
    kg = resolve_commit(repo, known_good)
    if not kg:
        return done("unmeasurable", RC_UNMEASURABLE, why="the known-good ref %r is not a commit of %s" % (known_good, repo))
    head = head_of(repo)
    doc.update(known_good=kg, head=head)
    first = run_probe(probe, repo, runner=runner, timeout=probe_timeout)
    doc["probe"] = first
    if first["result"] == "pass":
        return done("ok", RC_HEALTHY)
    if first["result"] == "unmeasurable":
        return done("unmeasurable", RC_UNMEASURABLE, "recorded_unmeasurable_no_rollback",
                    "the probe could not be measured, so nothing is rolled back: %s" % first["why"])
    # the probe failed: a measured failure
    if head == kg:
        return done("failed", RC_FAILED, "already_at_known_good",
                    "the probe fails and the working tree is already at the known-good commit")
    busy = operation_in_progress(repo)
    if busy:
        return done("unmeasurable", RC_UNMEASURABLE, "refused_operation_in_progress",
                    "a %s is in progress: the repository is left as it is" % busy)
    if dry_run:
        return done("would_roll_back", RC_FAILED, "would_roll_back",
                    "dry run: the probe fails; %s would be returned to %s" % (head[:12], kg[:12]))
    sw = git_switch(repo, kg, backup_root=backup_root)
    doc["switch"] = sw
    if not sw.get("ok"):
        return done("failed", RC_FAILED, "rollback_failed", str(sw.get("error") or "the switch failed"))
    again = run_probe(probe, repo, runner=runner, timeout=probe_timeout)
    doc["probe_after"] = again
    if again["result"] == "pass":
        return done("recovered", RC_RECOVERED, "rolled_back",
                    "the probe failed on %s; returned to %s and the probe passes" % (head[:12], kg[:12]))
    return done("failed", RC_FAILED, "rolled_back_still_failing",
                "the probe still does not pass on the known-good commit (%s)" % again["result"])
