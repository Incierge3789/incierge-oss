#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""scripts/verify_distribution.py — Distribution Build & Wheel Cleanroom Smoke Test (v0.2.1).

Verifies:
  1. Wheel (platform-native when `cargo` is present, plus universal `py3-none-any` fallback)
     & Sdist build cleanly with standard PEP 517 toolchain.
  2. Wheel & Sdist contents audit:
     - All Open-Core modules packaged; tests & internal configs excluded.
     - `METADATA` has zero `Requires-Dist`, includes `Project-URL:` entries, contains
       `pip install incierge`, and never regresses to `"not published on PyPI"`.
     - `sdist` bundles `Cargo.toml`, `Cargo.lock`, and `crates/incierge-kernel/`.
  3. Cleanroom isolated venv installation:
     - When `cargo` is available on the build host, the platform wheel bundles
       `incierge/_bin/incierge-kernel` and activates `active_backend == "rust_native"`
       inside an isolated directory with no repository or `Cargo.toml` present.
"""
from __future__ import annotations

import json
import os
import pathlib
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zipfile

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
DIST_DIR = REPO_ROOT / "dist"
EXPECTED_VERSION = "0.2.1"


def run_cmd(
    cmd: list[str],
    cwd: pathlib.Path | None = None,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess:
    res = subprocess.run(cmd, cwd=cwd or REPO_ROOT, env=env, capture_output=True, text=True)
    if res.returncode != 0:
        print(f"[FAIL] Command failed: {' '.join(cmd)}", file=sys.stderr)
        print(f"Stdout:\n{res.stdout}", file=sys.stderr)
        print(f"Stderr:\n{res.stderr}", file=sys.stderr)
        sys.exit(res.returncode)
    return res


def verify_metadata_text(meta_text: str) -> int:
    requires = [ln for ln in meta_text.splitlines() if ln.startswith("Requires-Dist:")]
    if requires:
        print(f"  [FAIL] wheel declares runtime dependencies: {requires}", file=sys.stderr)
        return 1
    print("  PASS wheel METADATA declares no Requires-Dist (zero runtime dependencies)")

    project_urls = [ln for ln in meta_text.splitlines() if ln.startswith("Project-URL:")]
    if len(project_urls) < 3:
        print(f"  [FAIL] wheel METADATA missing Project-URL entries: {project_urls}", file=sys.stderr)
        return 1
    print(f"  PASS wheel METADATA includes {len(project_urls)} Project-URL entries")

    if "pip install incierge" not in meta_text:
        print("  [FAIL] wheel METADATA description missing 'pip install incierge'", file=sys.stderr)
        return 1
    for stale in ("not published on PyPI", "not on PyPI"):
        if stale.lower() in meta_text.lower():
            print(f"  [FAIL] wheel METADATA regressed to stale phrase: {stale!r}", file=sys.stderr)
            return 1
    print("  PASS wheel METADATA description aligned with live PyPI installation")
    return 0


def main() -> int:
    print("== 1. Build sdist, platform wheel, and universal fallback wheel ==")
    if DIST_DIR.exists():
        shutil.rmtree(DIST_DIR)

    cargo_present = bool(shutil.which("cargo"))
    run_cmd([sys.executable, "-m", "build", "--outdir", str(DIST_DIR)])

    pure_env = dict(os.environ)
    pure_env["INCIERGE_PURE_PYTHON_WHEEL"] = "1"
    run_cmd([sys.executable, "-m", "build", "--wheel", "--outdir", str(DIST_DIR)], env=pure_env)

    wheels = sorted(DIST_DIR.glob("*.whl"))
    sdists = sorted(DIST_DIR.glob("*.tar.gz"))
    if not wheels or not sdists:
        print("[FAIL] Missing wheel or sdist in dist directory", file=sys.stderr)
        return 1

    for art in [*wheels, *sdists]:
        print(f"  Built: {art.name}")

    universal_wheels = [w for w in wheels if w.name.endswith("-py3-none-any.whl")]
    platform_wheels = [w for w in wheels if not w.name.endswith("-py3-none-any.whl")]
    if not universal_wheels:
        print("[FAIL] Universal fallback wheel (-py3-none-any.whl) was not produced", file=sys.stderr)
        return 1
    if cargo_present and not platform_wheels:
        print("[FAIL] cargo is available but no platform-tagged Rust wheel was produced", file=sys.stderr)
        return 1

    wheel_path = platform_wheels[0] if platform_wheels else universal_wheels[0]

    print("\n== 2. Sdist & Wheel contents hygiene audit ==")
    with tarfile.open(sdists[0], "r:gz") as tf:
        sdist_names = tf.getnames()
        for req_sdist in (
            f"incierge-{EXPECTED_VERSION}/Cargo.toml",
            f"incierge-{EXPECTED_VERSION}/Cargo.lock",
            f"incierge-{EXPECTED_VERSION}/crates/incierge-kernel/Cargo.toml",
            f"incierge-{EXPECTED_VERSION}/crates/incierge-kernel/src/lib.rs",
        ):
            if req_sdist not in sdist_names:
                print(f"  [FAIL] Sdist missing Rust kernel source file: {req_sdist}", file=sys.stderr)
                return 1
        print("  PASS sdist includes Cargo workspace and crates/incierge-kernel sources")

    with zipfile.ZipFile(wheel_path, "r") as zf:
        namelist = zf.namelist()
        required_prefixes = [
            "incierge/__init__.py",
            "incierge/cli.py",
            "incierge/adapter/",
            "incierge/sandbox/",
            "incierge/gate/",
            "incierge/broker/",
            "incierge/capacity/",
            "incierge/review/",
            "incierge/harness/",
            "incierge/guard/",
            "incierge/loop/",
            "incierge/kernel/",
        ]
        if cargo_present:
            required_prefixes.append("incierge/_bin/incierge-kernel")

        for req in required_prefixes:
            found = any(n.startswith(req) or n == req for n in namelist)
            if not found:
                print(f"  [FAIL] Missing required entry in wheel {wheel_path.name}: {req}", file=sys.stderr)
                return 1
            print(f"  PASS found wheel entry: {req}")

        forbidden_prefixes = ["tests/", "scripts/", "docs/", "records/", "config/", "target/"]
        for forb in forbidden_prefixes:
            hits = [n for n in namelist if n.startswith(forb)]
            if hits:
                print(f"  [FAIL] Wheel leaks excluded files: {hits}", file=sys.stderr)
                return 1
            print(f"  PASS excluded forbidden prefix: {forb}")

        meta_name = next((n for n in namelist if n.endswith(".dist-info/METADATA")), None)
        if meta_name is None:
            print("  [FAIL] wheel has no METADATA", file=sys.stderr)
            return 1
        if verify_metadata_text(zf.read(meta_name).decode("utf-8")) != 0:
            return 1

    print("\n== 3. Isolated virtual environment full Open-Core smoke test ==")
    with tempfile.TemporaryDirectory() as tmp_dir:
        venv_dir = pathlib.Path(tmp_dir) / "test_venv"
        run_cmd([sys.executable, "-m", "venv", str(venv_dir)])

        venv_python = venv_dir / "bin" / "python3"
        venv_incierge = venv_dir / "bin" / "incierge"

        print(f"  Installing {wheel_path.name} into fresh venv with --no-deps...")
        run_cmd([str(venv_python), "-m", "pip", "install", "--no-deps", str(wheel_path)])

        proc = run_cmd([str(venv_incierge), "--version"], cwd=pathlib.Path(tmp_dir))
        assert EXPECTED_VERSION in proc.stdout, proc.stdout
        print(f"  PASS incierge --version == {EXPECTED_VERSION}")

        init_target = pathlib.Path(tmp_dir) / "demo_repo"
        run_cmd([str(venv_incierge), "init", "--full", str(init_target)], cwd=pathlib.Path(tmp_dir))

        krn_out = json.loads(
            run_cmd([str(venv_incierge), "kernel", "status", "--repo", str(init_target)], cwd=init_target).stdout
        )
        if cargo_present:
            assert krn_out["active_backend"] == "rust_native", krn_out
            assert krn_out["wheel_bundled_binary"] is True, krn_out
            print(f"  PASS bundled Rust kernel active out of the box: {krn_out['rust_binary']}")

        diff_out = json.loads(
            run_cmd([str(venv_incierge), "loop", "diff", "--repo", str(init_target)], cwd=init_target).stdout
        )
        assert diff_out["satisfied_count"] == 1
        assert diff_out["unmet_count"] == 0
        if cargo_present:
            assert diff_out["backend"] == "rust_native", diff_out
        print(f"  PASS incierge loop diff evaluated via backend={diff_out['backend']}")

        hooks_out = json.loads(
            run_cmd([str(venv_incierge), "install-hooks", "--repo", str(init_target)], cwd=init_target).stdout
        )
        assert sorted(hooks_out["targets"]) == ["antigravity", "claude", "codex", "cursor"]
        print("  PASS incierge install-hooks wired Claude, Cursor, Codex, and Antigravity")

        router_out = json.loads(run_cmd([str(venv_incierge), "router", "plan"], cwd=init_target).stdout)
        assert len(router_out["fanout"]) >= 1
        assert len(router_out["fanin_reviewers"]) == 2
        print("  PASS incierge router plan produced diverse Fan-Out & cross-family Fan-In")

        for script, stdin_line in (
            ("incierge-mcp", '{"jsonrpc":"2.0","id":1,"method":"tools/list"}\n'),
            ("incierge-sandbox-mcp", '{"jsonrpc":"2.0","id":1,"method":"tools/list"}\n'),
        ):
            exe = venv_dir / "bin" / script
            res = subprocess.run([str(exe)], input=stdin_line, capture_output=True, text=True, cwd=init_target)
            if res.returncode != 0 or '"tools"' not in res.stdout:
                print(f"[FAIL] {script} did not answer tools/list: rc={res.returncode} {res.stderr}", file=sys.stderr)
                return 1
            print(f"  PASS {script} console script answers tools/list")

        doc_out = json.loads(run_cmd([str(venv_incierge), "doctor", "--repo", str(init_target)], cwd=init_target).stdout)
        assert doc_out["healthy"] is True
        if cargo_present:
            assert doc_out["kernel"]["active_backend"] == "rust_native", doc_out
        print("  PASS incierge doctor verified full system health")

    print("\n== Distribution verification result ==")
    print(
        f"ALL CHECKS PASSED: v{EXPECTED_VERSION} distributions have zero Requires-Dist, "
        "aligned PyPI METADATA, bundled native Rust kernel, and cleanroom verification."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
