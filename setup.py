#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Setuptools build hook for optional/platform-native Rust `incierge-kernel` wheels.

Modes:
  - Default (when `cargo` or `INCIERGE_PREBUILT_KERNEL_BIN` is available and
    `INCIERGE_PURE_PYTHON_WHEEL != 1`): compiles `crates/incierge-kernel` and
    embeds the executable at `incierge/_bin/incierge-kernel[.exe]` inside a
    platform-tagged wheel (`py3-none-<plat>`), keeping zero Python runtime
    dependencies (`Requires-Dist` empty).
  - Pure-Python fallback (`INCIERGE_PURE_PYTHON_WHEEL=1`, or when building from
    `sdist` on a host without `cargo`): emits a universal `py3-none-any` wheel
    backed by `incierge.loop.engine` (`python_stdlib_fallback`).
"""
from __future__ import annotations

import os
import pathlib
import shutil
import subprocess
import sysconfig
from setuptools import Distribution, setup
from setuptools.command.build_py import build_py as _build_py

try:
    from setuptools.command.bdist_wheel import bdist_wheel as _bdist_wheel
except ImportError:  # pragma: no cover - older setuptools fallback
    from wheel.bdist_wheel import bdist_wheel as _bdist_wheel  # type: ignore


REPO_ROOT = pathlib.Path(__file__).resolve().parent
MANIFEST_PATH = REPO_ROOT / "crates" / "incierge-kernel" / "Cargo.toml"


def _pure_python_requested() -> bool:
    return os.environ.get("INCIERGE_PURE_PYTHON_WHEEL", "").strip() == "1"


def _require_rust_kernel() -> bool:
    return os.environ.get("INCIERGE_REQUIRE_RUST_KERNEL", "").strip() == "1"


def _resolve_kernel_binary() -> pathlib.Path | None:
    if _pure_python_requested():
        return None

    prebuilt = os.environ.get("INCIERGE_PREBUILT_KERNEL_BIN", "").strip()
    if prebuilt:
        p = pathlib.Path(prebuilt)
        if not p.is_file():
            raise RuntimeError(f"INCIERGE_PREBUILT_KERNEL_BIN does not exist: {p}")
        return p

    cargo = shutil.which("cargo")
    if not cargo or not MANIFEST_PATH.is_file():
        if _require_rust_kernel():
            raise RuntimeError(
                f"INCIERGE_REQUIRE_RUST_KERNEL=1 but cargo={cargo!r}, manifest={MANIFEST_PATH.is_file()}"
            )
        return None

    target_triple = os.environ.get("INCIERGE_CARGO_TARGET", "").strip()
    cmd = [cargo, "build", "--release", "--locked", "--manifest-path", str(MANIFEST_PATH)]
    if target_triple:
        cmd.extend(["--target", target_triple])

    cargo_env = dict(os.environ)
    if sysconfig.get_platform().startswith("macosx-") and "MACOSX_DEPLOYMENT_TARGET" not in cargo_env:
        cargo_env["MACOSX_DEPLOYMENT_TARGET"] = "11.0" if "arm64" in sysconfig.get_platform() else "10.12"

    proc = subprocess.run(cmd, cwd=str(REPO_ROOT), env=cargo_env, capture_output=True, text=True)
    if proc.returncode != 0:
        if _require_rust_kernel():
            raise RuntimeError(f"cargo build failed ({proc.returncode}):\n{proc.stderr}")
        return None

    exe_name = "incierge-kernel.exe" if (os.name == "nt" or "windows" in target_triple) else "incierge-kernel"
    if target_triple:
        cand = REPO_ROOT / "target" / target_triple / "release" / exe_name
    else:
        cand = REPO_ROOT / "target" / "release" / exe_name

    if cand.is_file():
        return cand
    if _require_rust_kernel():
        raise RuntimeError(f"Compiled binary missing at expected path: {cand}")
    return None


def _should_bundle_rust() -> bool:
    if _pure_python_requested():
        return False
    return bool(
        os.environ.get("INCIERGE_PREBUILT_KERNEL_BIN", "").strip()
        or (shutil.which("cargo") and MANIFEST_PATH.is_file())
    )


def _default_wheel_plat_name() -> str:
    explicit = os.environ.get("INCIERGE_WHEEL_PLAT_NAME", "").strip()
    if explicit:
        return explicit.replace("-", "_")
    raw = sysconfig.get_platform().replace("-", "_").replace(".", "_")
    if raw == "linux_x86_64":
        return "manylinux2014_x86_64"
    if raw == "linux_aarch64":
        return "manylinux2014_aarch64"
    if raw.startswith("macosx_") and raw.endswith("_arm64"):
        return "macosx_11_0_arm64"
    if raw.startswith("macosx_") and raw.endswith("_x86_64"):
        return "macosx_10_12_x86_64"
    return raw


class KernelDistribution(Distribution):
    def has_ext_modules(self) -> bool:
        return _should_bundle_rust()


class BuildPyWithKernel(_build_py):
    def run(self) -> None:
        super().run()
        bin_src = _resolve_kernel_binary()
        if bin_src is None:
            return
        dest_dir = pathlib.Path(self.build_lib) / "incierge" / "_bin"
        dest_dir.mkdir(parents=True, exist_ok=True)
        (dest_dir / "__init__.py").write_text(
            '"""Bundled native incierge-kernel binary directory."""\n',
            encoding="utf-8",
        )
        dest_bin = dest_dir / bin_src.name
        shutil.copy2(bin_src, dest_bin)
        try:
            dest_bin.chmod(0o755)
        except OSError:
            pass


class BdistWheelWithKernel(_bdist_wheel):
    def finalize_options(self) -> None:
        super().finalize_options()
        if _should_bundle_rust():
            self.root_is_pure = False

    def get_tag(self) -> tuple[str, str, str]:
        if not _should_bundle_rust():
            return ("py3", "none", "any")
        return ("py3", "none", _default_wheel_plat_name())


setup(
    distclass=KernelDistribution,
    cmdclass={
        "build_py": BuildPyWithKernel,
        "bdist_wheel": BdistWheelWithKernel,
    },
)
