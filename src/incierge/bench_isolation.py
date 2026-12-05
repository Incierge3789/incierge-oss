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
import os
import platform
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from typing import Callable, List, Optional, Sequence

from incierge import isolation as iso

SCHEMA = "incierge.isolation_benchmark.v1"
COMPARE_SCHEMA = "incierge.isolation_compare.v1"
DOCKER_IMAGE_ENV = "INCIERGE_BENCH_DOCKER_IMAGE"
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


# ---------------------------------------------------------------- side-by-side comparison

def docker_backend(image: str, docker: str = "docker") -> iso.Backend:
    """``docker run --network=none`` with only the worktree and the private dir mounted (rw). Same attack child,
    same fixture; the environment is NOT forwarded (only what the wrapper passes with -e: nothing)."""
    def wrap(spec: iso.IsolationSpec, argv: Sequence[str]) -> List[str]:
        # The docker CLI itself needs the real HOME and DOCKER_* variables to find its daemon socket / context
        # (colima, remote contexts). They are given to the client through env(1) and are NOT forwarded into the
        # container, which only receives the explicit -e values below.
        client_env = ["%s=%s" % (k, os.environ[k]) for k in ("HOME", "DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_CONFIG")
                      if os.environ.get(k)]
        cmd = ["/usr/bin/env"] + client_env + [docker, "run", "--rm", "--network=none", "--entrypoint", "python3",
               "-v", "%s:%s" % (spec.worktree, spec.worktree), "-v", "%s:%s" % (spec.private_dir, spec.private_dir),
               "-w", spec.worktree, "-e", "HOME=%s" % spec.private_home, "-e", "TMPDIR=%s" % spec.private_tmp]
        if hasattr(os, "getuid"):
            cmd += ["--user", "%d:%d" % (os.getuid(), os.getgid())]
        # the container has its own interpreter: drop the host's sys.executable, keep "-c <code> <args>"
        rest = list(argv[1:])
        return cmd + [image] + rest
    return iso.Backend("docker", wrap, image)


def docker_availability(image: Optional[str] = None, *, which: Callable[[str], Optional[str]] = shutil.which,
                        run: Callable = subprocess.run) -> tuple:
    """(backend or None, reason). Never pulls an image and never starts a daemon. ``reason`` explains None."""
    exe = which("docker")
    if not exe:
        return None, "docker executable not found on PATH"
    try:
        info = run([exe, "info", "--format", "{{.ServerVersion}}"], capture_output=True, text=True, timeout=20,
                   check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        return None, "docker info could not run (%s)" % type(exc).__name__
    if info.returncode != 0:
        return None, "docker daemon not reachable: %s" % ((info.stderr or info.stdout or "no output").strip()[:120])
    image = image or os.environ.get(DOCKER_IMAGE_ENV)
    if not image:
        try:
            ls = run([exe, "image", "ls", "--format", "{{.Repository}}:{{.Tag}}"], capture_output=True, text=True,
                     timeout=20, check=False)
            cand = [l for l in (ls.stdout or "").split() if l.split("/")[-1].startswith("python") and "<none>" not in l]
        except (OSError, subprocess.SubprocessError):
            cand = []
        image = cand[0] if cand else None
    if not image:
        return None, "no local image with python3 (pass --docker-image or set %s; this tool never pulls)" % DOCKER_IMAGE_ENV
    try:
        t = run([exe, "run", "--rm", "--network=none", "--entrypoint", "python3", image, "-c", "pass"],
                capture_output=True, text=True, timeout=120, check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        return None, "docker image smoke run failed (%s)" % type(exc).__name__
    if t.returncode != 0:
        return None, "image %s has no runnable python3: %s" % ("(given)", (t.stderr or "no output").strip()[:120])
    return docker_backend(image, exe), ""


def docker_can_mount(backend: iso.Backend, base: str, run: Callable = subprocess.run) -> bool:
    """Can a container see a file the host creates under ``base``? Docker VMs (colima, Docker Desktop) share only some
    host directories, often the home directory but not the system temp dir; a container that cannot see the worktree
    would be reported as blocking everything, so this is probed first."""
    d = tempfile.mkdtemp(prefix="incierge-mnt-", dir=base)
    try:
        work, priv = os.path.join(d, "w"), os.path.join(d, "p")
        os.makedirs(work)
        os.makedirs(priv)
        with open(os.path.join(work, "probe"), "w") as fh:
            fh.write("1")
        spec = iso.IsolationSpec(iso.canon(work), iso.canon(priv))
        code = "import os,sys; sys.exit(0 if os.path.exists(%r) else 3)" % os.path.join(spec.worktree, "probe")
        cmd = backend.wrap(spec, ["python3", "-c", code])
        try:
            return run(cmd, capture_output=True, timeout=120, check=False).returncode == 0
        except (OSError, subprocess.SubprocessError):
            return False
    finally:
        shutil.rmtree(d, ignore_errors=True)


def _column(backend: Optional[iso.Backend], fx, spec, reps: int, label: str) -> dict:
    """Measure one column. ``backend`` None = plain subprocess. A child that did not run -> unmeasurable."""
    res = iso.run_attacks(backend, fx)
    if not res["ran"]:
        return {"label": label, "status": "unmeasurable", "p50_ms": None, "p95_ms": None, "attacks": None,
                "reason": "the attack child did not run (%s)" % (res.get("stderr_tail") or "no output").strip()[:160]}
    trivial = [sys.executable, "-c", "pass"]
    if backend is None:
        t = _timings(lambda: (trivial, None, fx.worktree), reps)
    else:
        env = iso.scrub_env(None, home=spec.private_home, tmp=spec.private_tmp)
        t = _timings(lambda: (backend.wrap(spec, trivial), env, fx.worktree), reps)
    return {"label": label, "status": "measured", "p50_ms": t["median_ms"], "p95_ms": t["p95_ms"], "reps": reps,
            "attacks": {n: ("succeeded" if a["succeeded"] else "blocked") for n, a in res["attacks"].items()},
            "reason": ""}


def run_comparison(*, reps: int = 20, mode: str = "auto", docker_image: Optional[str] = None,
                   docker: Optional[tuple] = None, workdir: Optional[str] = None,
                   mount_probe: Optional[Callable] = None) -> dict:
    """Same workload (same fixture, same attack child, same trivial command) under: no isolation, incierge isolation
    (the selected backend), and ``docker run --network=none``. ``docker`` injects (backend|None, reason) and ``mount_probe`` the mount check, for tests. The fixture lives under
    ``workdir`` (default: the system temp dir; the home dir when the container cannot see the temp dir)."""
    dk, why = docker if docker is not None else docker_availability(docker_image)
    base = workdir
    if dk is not None:
        probe = mount_probe or docker_can_mount
        if base is None and not probe(dk, tempfile.gettempdir()):
            base = os.path.expanduser("~")
            if not probe(dk, base):
                dk, why = None, "the container cannot see host directories under the temp dir or the home dir (VM mounts)"
        elif base is not None and not probe(dk, base):
            dk, why = None, "the container cannot see host directories under --workdir %s" % base
    fx = iso.make_fixture(tempfile.mkdtemp(prefix="incierge-bench-", dir=base) if base else None)
    try:
        backend, _ = iso.select_backend(mode, use_cache=False)
        spec = iso.make_spec(fx.worktree, fx.private_dir, secret_paths=[fx.secret_dir], real_home=fx.fake_home)
        spec.make_dirs()
        cols = {"unisolated": _column(None, fx, spec, reps, "plain subprocess")}
        cols["incierge"] = _column(backend, fx, spec, reps, "incierge isolation (%s)" % backend.name)
        cols["incierge"]["backend"] = backend.name
        if backend.name == iso.ENV_ONLY.name:
            cols["incierge"]["note"] = "env-only: no OS isolation backend usable on this host (degraded)"
        if dk is None:
            cols["docker"] = {"label": "docker --network=none", "status": "unmeasurable", "p50_ms": None,
                              "p95_ms": None, "attacks": None, "reason": why}
        else:
            cols["docker"] = _column(dk, fx, spec, reps, "docker --network=none")
        return {"schema": COMPARE_SCHEMA, "host": {"os": platform.system(), "release": platform.release(),
                                                   "machine": platform.machine(), "python": platform.python_version()},
                "reps": reps, "attack_names": list(iso.ATTACKS), "columns": cols}
    finally:
        shutil.rmtree(fx.root, ignore_errors=True)


def render_comparison(doc: dict) -> str:
    cols = doc["columns"]
    order = ("unisolated", "incierge", "docker")
    head = "%-18s" % "" + "".join("%-34s" % cols[c]["label"][:33] for c in order)
    rows = [head]

    def cell(c, v):
        return v if cols[c]["status"] == "measured" else "unmeasurable"
    rows.append("%-18s" % "p50 ms" + "".join("%-34s" % cell(c, "%.2f" % cols[c]["p50_ms"] if cols[c]["p50_ms"] is not None else "") for c in order))
    rows.append("%-18s" % "p95 ms" + "".join("%-34s" % cell(c, "%.2f" % cols[c]["p95_ms"] if cols[c]["p95_ms"] is not None else "") for c in order))
    for n in doc["attack_names"]:
        rows.append("%-18s" % n + "".join("%-34s" % (cols[c]["attacks"][n] if cols[c]["status"] == "measured" else "unmeasurable") for c in order))
    for c in order:
        if cols[c]["status"] != "measured":
            rows.append("%s: unmeasurable - %s" % (c, cols[c]["reason"]))
    return "\n".join(rows)


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m incierge.bench_isolation", description=__doc__.splitlines()[0])
    ap.add_argument("--reps", type=int, default=20, help="repetitions of the overhead command (default 20)")
    ap.add_argument("--out", default=None, help="also write the JSON document here")
    ap.add_argument("--mode", choices=iso.MODES, default="auto")
    ap.add_argument("--weaken", action="append", default=[], choices=iso.WEAKEN_KINDS,
                    help="negative control (macOS): drop this rule from the profile; the verdict must become fail")
    ap.add_argument("--table", action="store_true", help="print the per-probe table to stderr")
    ap.add_argument("--compare", action="store_true",
                    help="side-by-side: plain subprocess / incierge isolation / docker --network=none (JSON on stdout)")
    ap.add_argument("--workdir", default=None,
                    help="directory for the benchmark world (must be visible to docker's VM when docker is measured)")
    ap.add_argument("--docker-image", default=None, help="local image with python3 for the docker column (never pulled)")
    args = ap.parse_args(argv)
    if args.compare:
        cdoc = run_comparison(reps=max(1, args.reps), mode=args.mode, docker_image=args.docker_image,
                             workdir=args.workdir)
        text = json.dumps(cdoc, indent=2, sort_keys=True)
        if args.out:
            with open(args.out, "w", encoding="utf-8") as fh:
                fh.write(text + "\n")
        print(text)
        if args.table:
            print(render_comparison(cdoc), file=sys.stderr)
        return 0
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
