#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""tests/test_cleanroom.py — Cleanroom zero-dependency and Rule 5 gate conformance.

Ensures that:
1. `incierge` core codebase contains strictly ZERO third-party runtime dependencies.
2. All imports resolve exclusively to the Python Standard Library or `incierge` packages.
3. Test suites adhere to Rule 5 with explicit positive and negative controls.
"""
import ast
import pathlib
import sys
import unittest

ROOT_DIR = pathlib.Path(__file__).resolve().parent.parent
SRC_DIR = ROOT_DIR / "src" / "incierge"
TESTS_DIR = ROOT_DIR / "tests"

SRC = ROOT_DIR / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))


class TestCleanroomGovernance(unittest.TestCase):
    """Test suite for cleanroom architecture and zero external dependency guarantees."""

    def test_zero_external_runtime_dependencies(self):
        """Positive and Negative control: verify 100% pure standard library imports in src/incierge."""
        # Get standard library module names
        stdlib_names = set(sys.builtin_module_names)
        if hasattr(sys, "stdlib_module_names"):
            stdlib_names.update(sys.stdlib_module_names)
        else:
            # Python < 3.10 has no sys.stdlib_module_names: treat a top-level module as standard
            # library only if it is found in the interpreter's own stdlib directory (not in
            # site-packages), so a third-party import still fails.
            import importlib.util
            import sysconfig

            stdlib_dir = pathlib.Path(sysconfig.get_paths()["stdlib"]).resolve()
            for py_file in SRC_DIR.rglob("*.py"):
                for node in ast.walk(ast.parse(py_file.read_text(encoding="utf-8"))):
                    names = []
                    if isinstance(node, ast.Import):
                        names = [al.name.split(".")[0] for al in node.names]
                    elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                        names = [node.module.split(".")[0]]
                    for top in names:
                        spec = importlib.util.find_spec(top)
                        origin = getattr(spec, "origin", None)
                        if spec is not None and origin and origin not in ("built-in", "frozen"):
                            try:
                                in_stdlib = stdlib_dir in pathlib.Path(origin).resolve().parents
                            except OSError:
                                in_stdlib = False
                            if in_stdlib and "site-packages" not in origin:
                                stdlib_names.add(top)

        # Allow internal package name
        # Windows-only standard-library modules have no spec on other platforms, so the fallback above cannot see them.
        if not hasattr(sys, "stdlib_module_names"):
            stdlib_names.update({"msvcrt", "winreg", "_winapi", "nt"})
        allowed_top_levels = stdlib_names | {"incierge", "__future__"}

        external_imports = []
        inspected_files = 0

        for py_file in SRC_DIR.rglob("*.py"):
            inspected_files += 1
            code = py_file.read_text(encoding="utf-8")
            tree = ast.parse(code, filename=str(py_file))

            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        if top not in allowed_top_levels:
                            external_imports.append((str(py_file.relative_to(ROOT_DIR)), top, node.lineno))
                elif isinstance(node, ast.ImportFrom):
                    if node.level == 0 and node.module:
                        top = node.module.split(".")[0]
                        if top not in allowed_top_levels:
                            external_imports.append((str(py_file.relative_to(ROOT_DIR)), top, node.lineno))

        # Positive control assertion: must have scanned real files
        self.assertGreater(inspected_files, 5, "Cleanroom check must inspect at least 5 core source files")

        # Negative control assertion: zero external packages permitted
        self.assertEqual(
            external_imports,
            [],
            f"External third-party dependencies detected in cleanroom core: {external_imports}",
        )

    def test_rule5_falsifiable_test_coverage(self):
        """Positive and Negative control: ensure all test files feature positive and negative controls."""
        test_files = list(TESTS_DIR.glob("test_*.py"))
        self.assertGreater(len(test_files), 3, "Must have at least 4 test suites")

        for t_file in test_files:
            code = t_file.read_text(encoding="utf-8")
            code_lower = code.lower()
            # Falsifiability: must contain both positive and negative assertions
            has_positive = (
                "positive control" in code_lower
                or "陽性対照" in code  # legacy Japanese term, still accepted
                or "asserttrue" in code_lower
                or "assertequal" in code_lower
            )
            has_negative = (
                "negative control" in code_lower
                or "陰性対照" in code  # legacy Japanese term, still accepted
                or "assertraises" in code_lower
                or "assertfalse" in code_lower
                or "violates" in code_lower
            )

            self.assertTrue(
                has_positive,
                f"Test file {t_file.name} lacks positive control assertions",
            )
            self.assertTrue(
                has_negative,
                f"Test file {t_file.name} lacks negative control assertions (Rule 5 violation)",
            )


if __name__ == "__main__":
    unittest.main()
