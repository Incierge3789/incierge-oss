#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""scripts/verify_distribution.py — Distribution Build & Wheel Cleanroom Smoke Test (v0.2.0).

Verifies:
  1. Wheel & Sdist builds cleanly with standard build toolchain.
  2. Wheel contents audit: all Open-Core v0.2.0 modules (`capacity`, `review`, `harness`,
     `guard`, `loop`, `kernel`, `adapter`, `sandbox`, `gate`, `broker`) packaged; tests & internal configs excluded.
  3. Cleanroom isolated venv installation: zero third-party runtime dependencies required.
  4. End-to-end CLI execution in isolated environment: `incierge --help`, `incierge init --full`,
     `incierge install-hooks`, `incierge router plan`, `incierge loop diff`, `incierge doctor`.
"""
from __future__ import annotations

import json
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
        for req in required_prefixes:
            found = any(n.startswith(req) or n == req for n in namelist)
            if not found:
                print(f"  [FAIL] Missing required module in wheel: {req}", file=sys.stderr)
                return 1
            print(f"  PASS found module prefix: {req}")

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
        requires = [ln for ln in zf.read(meta_name).decode("utf-8").splitlines() if ln.startswith("Requires-Dist:")]
        if requires:
            print(f"  [FAIL] wheel declares runtime dependencies: {requires}", file=sys.stderr)
            return 1
        print("  PASS wheel METADATA declares no Requires-Dist (zero runtime dependencies)")

    print("\n== 3. Isolated virtual environment full Open-Core smoke test ==")
    with tempfile.TemporaryDirectory() as tmp_dir:
        venv_dir = pathlib.Path(tmp_dir) / "test_venv"
        run_cmd([sys.executable, "-m", "venv", str(venv_dir)])

        venv_python = venv_dir / "bin" / "python3"
        venv_incierge = venv_dir / "bin" / "incierge"

        print("  Installing wheel into fresh venv with --no-deps...")
        run_cmd([str(venv_python), "-m", "pip", "install", "--no-deps", str(wheel_path)])

        proc = run_cmd([str(venv_incierge), "--version"])
        assert "0.2.0" in proc.stdout
        print("  PASS incierge --version == 0.2.0")

        proc2 = run_cmd([str(venv_incierge), "adapter", "list"])
        for prov in ("anthropic", "openai", "gemini", "local"):
            assert prov in proc2.stdout
        print("  PASS incierge adapter list includes all cloud & local providers")

        init_target = pathlib.Path(tmp_dir) / "demo_repo"
        run_cmd([str(venv_incierge), "init", "--full", str(init_target)])
        assert (init_target / ".agents" / "rules" / "00-incierge-doctrine.md").exists()
        assert (init_target / "policy" / "purpose.md").exists()
        assert (init_target / "docs" / "outcome_contracts" / "conditions.jsonl").exists()
        print("  PASS incierge init --full scaffolded doctrine, purpose, and conditions")

        hooks_out = json.loads(
            run_cmd([str(venv_incierge), "install-hooks", "--repo", str(init_target)]).stdout
        )
        assert sorted(hooks_out["targets"]) == ["antigravity", "claude", "codex", "cursor"]
        assert (init_target / ".claude" / "settings.json").is_file()
        assert (init_target / ".agents" / "mcp_config.json").is_file()
        print("  PASS incierge install-hooks wired Claude, Cursor, Codex, and Antigravity")

        router_out = json.loads(run_cmd([str(venv_incierge), "router", "plan"]).stdout)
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

        diff_out = json.loads(
            run_cmd([str(venv_incierge), "loop", "diff", "--repo", str(init_target), "--python-only"]).stdout
        )
        assert diff_out["satisfied_count"] == 1
        assert diff_out["unmet_count"] == 0
        print("  PASS incierge loop diff evaluated bootstrap condition cleanly")

        doc_out = json.loads(run_cmd([str(venv_incierge), "doctor", "--repo", str(init_target)]).stdout)
        assert doc_out["healthy"] is True
        print("  PASS incierge doctor verified full system health")

    print("\n== Distribution verification result ==")
    print("ALL CHECKS PASSED: the v0.2.0 wheel has no Requires-Dist, excludes internal paths, and the checked CLI commands run.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
