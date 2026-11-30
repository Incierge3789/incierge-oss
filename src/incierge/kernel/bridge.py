#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""incierge.kernel.bridge — Seamless Rust `incierge-kernel` + Python Stdlib Fallback Bridge.

When `cargo` is installed and `crates/incierge-kernel` has been built (`incierge kernel build`),
high-frequency deterministic operations execute through the native Rust binary.
In environments without a Rust toolchain, identical JSON-schema execution runs via
`incierge.loop.engine` using 100% Python Standard Library (zero external dependencies).
"""
from __future__ import annotations

import json
import os
import pathlib
import shutil
import subprocess
from typing import Any, Dict, Optional

from incierge.loop.engine import diff_compute, mahoraga_scan


def _bundled_kernel_candidate() -> pathlib.Path:
    exe_name = "incierge-kernel.exe" if os.name == "nt" else "incierge-kernel"
    return pathlib.Path(__file__).resolve().parent.parent / "_bin" / exe_name


def _ensure_executable(path: pathlib.Path) -> bool:
    if not path.is_file():
        return False
    if os.access(path, os.X_OK):
        return True
    if os.name != "nt":
        try:
            path.chmod(path.stat().st_mode | 0o111)
        except OSError:
            return False
    return os.access(path, os.X_OK)


def find_rust_kernel_binary(repo_root: Optional[pathlib.Path] = None) -> Optional[pathlib.Path]:
    """Locate a compiled `incierge-kernel`: `INCIERGE_KERNEL_BIN`, bundled wheel `_bin/`, else repo `target/` or `.incierge/bin/`."""
    env_bin = os.environ.get("INCIERGE_KERNEL_BIN", "").strip()
    if env_bin:
        p = pathlib.Path(env_bin)
        if _ensure_executable(p):
            return p

    roots = []
    if repo_root:
        roots.append(repo_root.resolve())
    pkg_repo = pathlib.Path(__file__).resolve().parents[3]
    if pkg_repo not in roots:
        roots.append(pkg_repo)

    exe_name = "incierge-kernel.exe" if os.name == "nt" else "incierge-kernel"
    for r in roots:
        for rel in (
            pathlib.Path("target") / "release" / exe_name,
            pathlib.Path("target") / "debug" / exe_name,
            pathlib.Path(".incierge") / "bin" / exe_name,
        ):
            cand = r / rel
            if _ensure_executable(cand):
                return cand

    bundled = _bundled_kernel_candidate()
    if _ensure_executable(bundled):
        return bundled

    # Deliberately no PATH lookup: another program may be installed under the same name,
    # and running it with these arguments would not be this kernel.
    return None


def kernel_status(repo_root: Optional[pathlib.Path] = None) -> Dict[str, Any]:
    root = (repo_root or pathlib.Path(__file__).resolve().parents[3]).resolve()
    manifest = root / "crates" / "incierge-kernel" / "Cargo.toml"
    cargo_bin = shutil.which("cargo")
    bundled = _bundled_kernel_candidate()
    bin_path = find_rust_kernel_binary(root)
    return {
        "active_backend": "rust_native" if bin_path else "python_stdlib_fallback",
        "rust_binary": str(bin_path) if bin_path else None,
        "wheel_bundled_binary": bundled.is_file(),
        "cargo_available": bool(cargo_bin),
        "crate_manifest_present": manifest.is_file(),
    }


def build_rust_kernel(repo_root: Optional[pathlib.Path] = None, release: bool = True) -> Dict[str, Any]:
    """Compile `crates/incierge-kernel` via `cargo build` when Rust toolchain is available."""
    root = (repo_root or pathlib.Path(__file__).resolve().parents[3]).resolve()
    manifest = root / "crates" / "incierge-kernel" / "Cargo.toml"
    if not manifest.is_file():
        return {"built": False, "reason": f"Cargo manifest not found at {manifest}"}
    cargo_bin = shutil.which("cargo")
    if not cargo_bin:
        return {"built": False, "reason": "cargo_not_installed_using_python_fallback"}

    cmd = [cargo_bin, "build", "--manifest-path", str(manifest)]
    if release:
        cmd.append("--release")
    proc = subprocess.run(cmd, cwd=str(root), capture_output=True, text=True)
    if proc.returncode != 0:
        return {"built": False, "exit_code": proc.returncode, "reason": proc.stderr.strip()}

    bin_path = find_rust_kernel_binary(root)
    return {
        "built": bool(bin_path),
        "rust_binary": str(bin_path) if bin_path else None,
        "reason": "ok" if bin_path else "binary_not_found_after_build",
    }


def run_kernel_diff_compute(
    repo_root: pathlib.Path,
    conditions_path: Optional[pathlib.Path] = None,
    prefer_rust: bool = True,
) -> Dict[str, Any]:
    root = repo_root.resolve()
    cpath = (conditions_path or (root / "docs" / "outcome_contracts" / "conditions.jsonl")).resolve()
    bin_path = find_rust_kernel_binary(root) if prefer_rust else None
    if bin_path:
        proc = subprocess.run(
            [str(bin_path), "diff-compute", "--repo", str(root), "--conditions", str(cpath)],
            capture_output=True,
            text=True,
        )
        if proc.returncode == 0:
            data: Dict[str, Any] = json.loads(proc.stdout)
            data["backend"] = "rust_native"
            return data
        raise RuntimeError(proc.stderr.strip() or f"rust diff-compute exited {proc.returncode}")

    rep = diff_compute(root, conditions_path=cpath)
    out = rep.to_dict()
    out["backend"] = "python_stdlib_fallback"
    return out


def run_kernel_mahoraga_scan(
    observations_path: pathlib.Path,
    threshold: int = 2,
    repo_root: Optional[pathlib.Path] = None,
    prefer_rust: bool = True,
) -> Dict[str, Any]:
    obs = observations_path.resolve()
    bin_path = find_rust_kernel_binary(repo_root) if prefer_rust else None
    if bin_path:
        proc = subprocess.run(
            [str(bin_path), "mahoraga-scan", "--observations", str(obs), "--threshold", str(threshold)],
            capture_output=True,
            text=True,
        )
        if proc.returncode == 0:
            data: Dict[str, Any] = json.loads(proc.stdout)
            data["backend"] = "rust_native"
            return data
        raise RuntimeError(proc.stderr.strip() or f"rust mahoraga-scan exited {proc.returncode}")

    rep = mahoraga_scan(obs, threshold=threshold)
    out = rep.to_dict()
    out["backend"] = "python_stdlib_fallback"
    return out
