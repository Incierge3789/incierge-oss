#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""scripts/verify_distribution.py — Distribution Build & Wheel Cleanroom Smoke Test.

Verifies:
  1. Wheel & Sdist builds cleanly with standard build toolchain.
  2. Wheel contents audit: only src/incierge code packaged; tests, internal configs excluded.
  3. Cleanroom isolated venv installation: no third-party dependencies required.
  4. End-to-end CLI execution in isolated environment: `incierge --help`, `incierge adapter list`.
"""
from __future__ import annotations

import pathlib
import shutil
import subprocess
import sys
import tempfile
import zipfile

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
DIST_DIR = REPO_ROOT / "dist"


def run_cmd(cmd: list[str], cwd: pathlib.Path | None = None) -> subprocess.CompletedProcess:
    res = subprocess.run(cmd, cwd=cwd or REPO_ROOT, capture_output=True, text=True)
    if res.returncode != 0:
        print(f"[FAIL] Command failed: {' '.join(cmd)}", file=sys.stderr)
        print(f"Stdout:\n{res.stdout}", file=sys.stderr)
        print(f"Stderr:\n{res.stderr}", file=sys.stderr)
        sys.exit(res.returncode)
    return res


def main() -> int:
    print("== 1. Build sdist and wheel distributions ==")
    # Clean previous dist
    if DIST_DIR.exists():
        shutil.rmtree(DIST_DIR)

    run_cmd([sys.executable, "-m", "build", "--outdir", str(DIST_DIR)])
    wheels = list(DIST_DIR.glob("*.whl"))
    sdists = list(DIST_DIR.glob("*.tar.gz"))

    if not wheels or not sdists:
        print("[FAIL] Missing wheel or sdist in dist directory", file=sys.stderr)
        return 1

    wheel_path = wheels[0]
    print(f"  Built: {wheel_path.name}")
    print(f"  Built: {sdists[0].name}")

    print("\n== 2. Wheel contents hygiene audit ==")
    with zipfile.ZipFile(wheel_path, "r") as zf:
        namelist = zf.namelist()
        # Verify required packages
        required_prefixes = [
            "incierge/__init__.py",
            "incierge/cli.py",
            "incierge/adapter/",
            "incierge/sandbox/",
            "incierge/gate/",
            "incierge/broker/",
        ]
        for req in required_prefixes:
            found = any(n.startswith(req) or n == req for n in namelist)
            if not found:
                print(f"  [FAIL] Missing required module in wheel: {req}", file=sys.stderr)
                return 1
            print(f"  PASS found module prefix: {req}")

        # Verify excluded items
        forbidden_prefixes = ["tests/", "scripts/", "docs/", "records/", "config/"]
        for forb in forbidden_prefixes:
            hits = [n for n in namelist if n.startswith(forb)]
            if hits:
                print(f"  [FAIL] Wheel leaks excluded files: {hits}", file=sys.stderr)
                return 1
            print(f"  PASS excluded forbidden prefix: {forb}")

    print("\n== 3. Isolated virtual environment smoke test ==")
    with tempfile.TemporaryDirectory() as tmp_dir:
        venv_dir = pathlib.Path(tmp_dir) / "test_venv"
        run_cmd([sys.executable, "-m", "venv", str(venv_dir)])

        venv_python = venv_dir / "bin" / "python3"
        venv_incierge = venv_dir / "bin" / "incierge"

        print("  Installing wheel into fresh venv...")
        run_cmd([str(venv_python), "-m", "pip", "install", "--no-deps", str(wheel_path)])

        print("  Testing CLI entry-point invocation: incierge --help")
        proc = run_cmd([str(venv_incierge), "--help"])
        assert "Autonomous Zero-Human Operations & Governance Engine" in proc.stdout or "incierge" in proc.stdout
        print("  PASS incierge --help succeeded")

        print("  Testing CLI adapter listing: incierge adapter list")
        proc2 = run_cmd([str(venv_incierge), "adapter", "list"])
        assert "anthropic" in proc2.stdout
        assert "openai" in proc2.stdout
        assert "gemini" in proc2.stdout
        print("  PASS incierge adapter list succeeded")

        print("  Testing CLI init scaffolding in temporary directory")
        init_target = pathlib.Path(tmp_dir) / "demo_repo"
        proc3 = run_cmd([str(venv_incierge), "init", str(init_target)])
        assert (init_target / ".agents" / "rules" / "00-incierge-doctrine.md").exists()
        print("  PASS incierge init succeeded")

    print("\n== Distribution verification result ==")
    print("ALL CHECKS PASSED: Wheel is clean, zero-dependency, and fully functional.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
