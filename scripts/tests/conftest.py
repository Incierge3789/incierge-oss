"""Collect the script-style checks in this directory as pytest items.

Every ``test_*.py`` here is a standalone script: it runs its checks at import time and ends with ``sys.exit``.
``scripts/run_tests.py`` runs each one as a child process. Before this file, a bare ``pytest`` (testpaths includes
``scripts/tests``) imported them, the first ``sys.exit`` reached pytest's main loop, and the whole session ended as
an INTERNALERROR with "no tests ran" — zero tests reported as a run, for every file in the repository.

Here each script becomes one item that runs it the same way ``run_tests.py`` does (``sys.executable <file>`` from
the repository root) and passes only on exit code 0. Nothing is imported, so a script cannot end the session, and a
script that exits non-zero, or cannot be started, fails its item.
"""
from __future__ import annotations

import pathlib
import subprocess
import sys

import pytest

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent.parent


def pytest_pycollect_makemodule(module_path, parent):
    path = pathlib.Path(str(module_path)).resolve()
    if path.parent == HERE and path.name.startswith("test_"):
        return ScriptFile.from_parent(parent, path=path)
    return None


class ScriptFile(pytest.File):
    def collect(self):
        yield ScriptItem.from_parent(self, name=self.path.name)


class ScriptItem(pytest.Item):
    def runtest(self):
        r = subprocess.run([sys.executable, str(self.path)], cwd=ROOT, capture_output=True, text=True)
        self.add_report_section("call", "script output", (r.stdout or "") + (r.stderr or ""))
        if r.returncode != 0:
            raise ScriptFailed(f"{self.path.name} exited {r.returncode}\n{(r.stdout or '')[-4000:]}{(r.stderr or '')[-4000:]}")

    def repr_failure(self, excinfo):
        if isinstance(excinfo.value, ScriptFailed):
            return str(excinfo.value)
        return super().repr_failure(excinfo)

    def reportinfo(self):
        return self.path, None, f"script {self.path.name}"


class ScriptFailed(Exception):
    pass
