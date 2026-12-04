#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: LicenseRef-FSL-1.1-Apache-2.0
# Licensed under the Functional Source License, Version 1.1, Apache 2.0 Future License
# (FSL-1.1-Apache-2.0). See LICENSE-FSL in this directory.
"""Pro: the continuous rollback reflex (``incierge rollback watch --interval S``).

Every ``interval`` seconds the one-shot reflex (``incierge.rollback.rollback``) runs. The known-good commit is tracked:
a cycle whose probe is healthy records the checked HEAD as the new known-good (state file
``$INCIERGE_HOME/state/rollback_watch/known_good.json``), so a later failure returns to the last commit that was seen
healthy. ``--known-good`` seeds the first cycle. One JSON line per cycle goes to stdout. Zero model calls.
"""
from __future__ import annotations

import json
import os
import re
import sys
import time
from pathlib import Path
from typing import Callable, Optional

from incierge import rollback as rb

_SHA = re.compile(r"[0-9a-f]{40}")


def state_file(repo) -> Path:
    key = re.sub(r"[^A-Za-z0-9_.-]+", "_", str(Path(repo).resolve()))[-120:]
    return rb.incierge_home() / "state" / "rollback_watch" / ("known_good_%s.json" % key)


def read_known_good(repo) -> str:
    """The recorded known-good sha of ``repo`` ('' = none or unreadable; unreadable is said on stderr)."""
    p = state_file(repo)
    if not p.is_file():
        return ""
    try:
        doc = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        print("[incierge.pro.watch] %s unreadable (%s): no known-good recorded" % (p, type(exc).__name__), file=sys.stderr)
        return ""
    sha = str((doc or {}).get("commit") or "") if isinstance(doc, dict) else ""
    return sha if _SHA.fullmatch(sha) else ""


def record_known_good(repo, commit: str) -> None:
    if not _SHA.fullmatch(commit):
        raise ValueError("known-good must be a full commit sha, got %r" % (commit,))
    p = state_file(repo)
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_name(p.name + ".%d.tmp" % os.getpid())
    tmp.write_text(json.dumps({"commit": commit, "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}) + "\n",
                   encoding="utf-8")
    os.replace(str(tmp), str(p))


def watch(repo, *, probe: str, interval: float, known_good: Optional[str] = None, max_cycles: Optional[int] = None,
          dry_run: bool = False, runner=None, sleep: Callable[[float], None] = time.sleep, emit=None,
          backup_root: Optional[Path] = None) -> int:
    """Run the reflex until ``max_cycles`` (None = until interrupted). Returns the exit code of the last cycle."""
    emit = emit or (lambda doc: print(json.dumps(doc, ensure_ascii=False), flush=True))
    seed = known_good or ""
    last_rc = rb.RC_UNMEASURABLE
    cycle = 0
    while max_cycles is None or cycle < max_cycles:
        cycle += 1
        kg = read_known_good(repo) or seed
        if not kg:
            doc = {"schema": rb.SCHEMA, "cycle": cycle, "state": "unmeasurable", "rc": rb.RC_UNMEASURABLE,
                   "why": "no known-good commit yet: pass --known-good REF for the first cycle"}
            emit(doc)
            last_rc = rb.RC_UNMEASURABLE
        else:
            doc = rb.rollback(repo, known_good=kg, probe=probe, dry_run=dry_run, runner=runner, backup_root=backup_root)
            doc["cycle"] = cycle
            if doc["state"] == "ok":
                head = rb.head_of(repo)
                if head:
                    try:
                        record_known_good(repo, head)
                        doc["known_good_recorded"] = head
                    except (OSError, ValueError) as exc:
                        print("[incierge.pro.watch] known-good not recorded: %s" % exc, file=sys.stderr)
            emit(doc)
            last_rc = doc["rc"]
        if max_cycles is not None and cycle >= max_cycles:
            break
        sleep(interval)
    return last_rc
