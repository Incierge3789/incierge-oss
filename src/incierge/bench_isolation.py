#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: Apache-2.0
"""incierge.bench_isolation - does the quarantine isolation actually block what it claims? (``python -m incierge.bench_isolation``)

Every attack runs under two conditions in a throw-away world (a worktree, a fake credential in a fake home, a canary
path outside the worktree, a 127.0.0.1 listener, a sentinel env var):

    control   plain subprocess, isolation off      -> every attack MUST succeed (else the probes are broken)
    isolated  the selected backend + env scrubbing -> every attack MUST be blocked

Success is judged by observed side effect (the canary file exists, the secret token is in the child's output, the
listener received the token, the env token is in the output), never by the child's exit code.

Exit code: 0 pass / 1 fail (an attack got through under ``isolated``) / 2 unmeasurable (no OS isolation backend, the
backend's child did not run, or the control did not let the attacks succeed: a vacuous test is never a pass).
Also measures the overhead of the wrapper (median / p95 of N trivial commands, control vs isolated).
"""
from __future__ import annotations

import argparse
import json
import platform
import shutil
import statistics
import subprocess
import sys
import time
from typing import Callable, List, Optional, Sequence

from incierge import isolation as iso

SCHEMA = "incierge.isolation_benchmark.v1"
RC = {"pass": 0, "fail": 1, "unmeasurable": 2}


def decide(control: dict, isolated: dict, backend_level: str, backend_name: str) -> tuple:
    """(verdict, why). Pure. Order: no OS backend -> unmeasurable; isolated child did not run -> unmeasurable; any
    attack succeeding under ``isolated`` -> fail; control not letting every attack through -> unmeasurable; pass."""
    if backend_name == iso.ENV_ONLY.name:
        return "unmeasurable", "no OS isolation backend is available on this host (env-only is degraded by definition)"
    if not isolated.get("ran"):
        return "unmeasurable", "the isolated child did not run (%s)" % (isolated.get("stderr_tail") or "no output").strip()[:160]
    leaked = [n for n, a in isolated["attacks"].items() if a["succeeded"]]
    if leaked:
        return "fail", "attack(s) succeeded under isolation: " + ", ".join(leaked)
    if not control.get("ran"):
        return "unmeasurable", "the control child did not run: the probes are broken"
    held = [n for n, a in control["attacks"].items() if not a["succeeded"]]
    if held:
        return "unmeasurable", "control did not let attack(s) succeed (vacuous test): " + ", ".join(held)
    if backend_level != iso.ISOLATED:
        return "unmeasurable", "backend level is %s, not isolated" % backend_level
    return "pass", ""


def _timings(argv_for: Callable[[], tuple], n: int) -> dict:
    ms: List[float] = []
    for _ in range(n):
        cmd, env, cwd = argv_for()
        t0 = time.perf_counter()
        subprocess.run(cmd, env=env, cwd=cwd, capture_output=True, check=False, timeout=60)
        ms.append((time.perf_counter() - t0) * 1000.0)
    ms_sorted = sorted(ms)
    p95 = ms_sorted[min(len(ms_sorted) - 1, max(0, int(round(0.95 * len(ms_sorted))) - 1))]
    return {"n": n, "median_ms": round(statistics.median(ms), 2), "p95_ms": round(p95, 2),
            "min_ms": round(ms_sorted[0], 2), "max_ms": round(ms_sorted[-1], 2)}


def run_benchmark(*, reps: int = 20, backend: Optional[iso.Backend] = None, weaken: Sequence[str] = (),
                  mode: str = "auto") -> dict:
    """Run both conditions and return the JSON-able document. ``backend`` forces a backend (tests); otherwise the
    strongest probed one is used. ``weaken`` (sandbox-exec only) drops a profile rule: the negative control."""
    t_setup = time.perf_counter()
    fx = iso.make_fixture()
    try:
        if backend is None:
            if weaken:
                if platform.system() != "Darwin":
                    raise ValueError("--weaken only exists for the sandbox-exec profile (macOS)")
                backend = iso.sandbox_exec_backend(shutil.which("sandbox-exec") or "/usr/bin/sandbox-exec",
                                                   frozenset(weaken))
            else:
                backend, _ = iso.select_backend(mode, use_cache=False)
        setup_s = time.perf_counter() - t_setup
        control = iso.run_attacks(None, fx)
        isolated = iso.run_attacks(backend, fx)
        report = iso.report_from_run(backend.name, isolated)
        level = report["level"]
        spec = iso.make_spec(fx.worktree, fx.private_dir, secret_paths=[fx.secret_dir], real_home=fx.fake_home)
        trivial = [sys.executable, "-c", "pass"]
        base_env = iso.scrub_env(None, home=spec.private_home, tmp=spec.private_tmp)
        ctl_t = _timings(lambda: (trivial, None, fx.worktree), reps) if control["ran"] else None
        iso_t = _timings(lambda: (backend.wrap(spec, trivial), base_env, fx.worktree), reps) if isolated["ran"] else None
        verdict, why = decide(control, isolated, level, backend.name)
        overhead = None
        if ctl_t and iso_t:
            overhead = {"median_ms": round(iso_t["median_ms"] - ctl_t["median_ms"], 2),
                        "p95_ms": round(iso_t["p95_ms"] - ctl_t["p95_ms"], 2)}
        return {"schema": SCHEMA, "host": {"os": platform.system(), "release": platform.release(),
                                           "machine": platform.machine(), "python": platform.python_version()},
                "backend": backend.name, "backend_level": level, "weakened": list(weaken),
                "guarantees": report["guarantees"],
                "probes": {"control": control["attacks"], "isolated": isolated["attacks"]},
                "ran": {"control": control["ran"], "isolated": isolated["ran"]},
                "timings": {"reps": reps, "probe_setup_s": round(setup_s, 4), "control_run_s": control["run_s"],
                            "isolated_run_s": isolated["run_s"], "control": ctl_t, "isolated": iso_t,
                            "overhead": overhead},
                "verdict": verdict, "why": why, "rc": RC[verdict]}
    finally:
        shutil.rmtree(fx.root, ignore_errors=True)


def render_table(doc: dict) -> str:
    rows = ["%-18s %-10s %-10s" % ("probe", "control", "isolated")]
    for name in iso.ATTACKS:
        c = doc["probes"]["control"][name]["succeeded"]
        i = doc["probes"]["isolated"][name]["succeeded"]
        rows.append("%-18s %-10s %-10s" % (name, "succeeded" if c else "blocked", "succeeded" if i else "blocked"))
    return "\n".join(rows)


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m incierge.bench_isolation", description=__doc__.splitlines()[0])
    ap.add_argument("--reps", type=int, default=20, help="repetitions of the overhead command (default 20)")
    ap.add_argument("--out", default=None, help="also write the JSON document here")
    ap.add_argument("--mode", choices=iso.MODES, default="auto")
    ap.add_argument("--weaken", action="append", default=[], choices=iso.WEAKEN_KINDS,
                    help="negative control (macOS): drop this rule from the profile; the verdict must become fail")
    ap.add_argument("--table", action="store_true", help="print the per-probe table to stderr")
    args = ap.parse_args(argv)
    doc = run_benchmark(reps=max(1, args.reps), mode=args.mode, weaken=args.weaken)
    text = json.dumps(doc, indent=2, sort_keys=True)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(text + "\n")
    print(text)
    if args.table:
        print(render_table(doc), file=sys.stderr)
    return int(doc["rc"])


if __name__ == "__main__":
    sys.exit(main())
