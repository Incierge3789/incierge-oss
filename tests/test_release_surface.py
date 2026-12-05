#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""`action.yml` (composite GitHub Action) and `.github/workflows/release.yml` (crates.io job independence).

The action's command line is checked against the real argparse tree of `incierge quarantine` (taken from the CLI
itself, not from a copy kept here). The checks are plain text checks so they run without PyYAML; when PyYAML is
installed the files are also parsed as YAML. Each check has a negative case that it must reject.
"""
import os
import pathlib
import re
import subprocess
import sys
import unittest
from unittest.mock import patch

ROOT = pathlib.Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

ACTION = (ROOT / "action.yml").read_text(encoding="utf-8")
RELEASE = (ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")


# ---- action.yml helpers (operate on text so that a mutated copy can be checked) ----

def split_top(text, key):
    """Lines of the top-level block `key:` (indent 0) up to the next top-level key."""
    out, on = [], False
    for line in text.splitlines():
        if re.match(r"^[A-Za-z_-]+:", line):
            on = line.startswith(key + ":")
            continue
        if on:
            out.append(line)
    return out


def input_names(text):
    return re.findall(r"^  ([A-Za-z0-9_-]+):\s*$", "\n".join(split_top(text, "inputs")), re.M)


def referenced_inputs(text):
    return set(re.findall(r"\$\{\{\s*inputs\.([A-Za-z0-9_-]+)\s*\}\}", text))


def steps(text):
    """Each step of runs.steps as its text block."""
    body = "\n".join(split_top(text, "runs"))
    parts = re.split(r"^    - ", body, flags=re.M)[1:]
    return parts


def runs_using(text):
    m = re.search(r"^  using:\s*(\S+)", "\n".join(split_top(text, "runs")), re.M)
    return m.group(1) if m else None


def run_steps_without_shell(text):
    return [s.splitlines()[0] for s in steps(text) if re.search(r"^      run:", s, re.M) and not re.search(r"^      shell:\s*\S+", s, re.M)]


def quarantine_step(text):
    for s in steps(text):
        if "quarantine check" in s and re.search(r"^      run:", s, re.M):
            return s
    return None


def used_flags(step):
    run = step.split("run:", 1)[1]
    return set(re.findall(r"(?<![\w-])(--[a-z][a-z-]*)", run))


def cli_quarantine_help():
    env = dict(os.environ, PYTHONPATH=str(SRC))
    r = subprocess.run([sys.executable, "-m", "incierge.cli", "quarantine", "--help"], capture_output=True, text=True, env=env)
    return r.returncode, r.stdout


def cli_flags(help_text):
    return set(re.findall(r"(?<![\w-])(--[a-z][a-z-]*)", help_text)) - {"--help"}


class ActionManifest(unittest.TestCase):
    def test_parses_as_yaml_when_available(self):
        try:
            import yaml
        except ImportError:
            self.skipTest("PyYAML not installed; the text checks below still run")
        doc = yaml.safe_load(ACTION)
        self.assertEqual(doc["runs"]["using"], "composite")
        self.assertTrue(doc["inputs"])
        with self.assertRaises(Exception):
            yaml.safe_load("runs:\n  using: composite\n   bad: [")

    def test_composite_with_a_shell_on_every_run_step(self):
        self.assertEqual(runs_using(ACTION), "composite")
        self.assertGreaterEqual(len(steps(ACTION)), 3, "an empty step list would pass vacuously")
        self.assertEqual(run_steps_without_shell(ACTION), [])
        self.assertTrue(any("actions/setup-python@" in s for s in steps(ACTION)))

    def test_every_referenced_input_is_declared(self):
        declared = set(input_names(ACTION))
        self.assertIn("checks", declared, "positive control: the declared inputs are visible")
        self.assertTrue(referenced_inputs(ACTION))
        self.assertEqual(referenced_inputs(ACTION) - declared, set())

    def test_command_matches_the_real_cli_parser(self):
        rc, help_text = cli_quarantine_help()
        self.assertEqual(rc, 0, help_text)
        step = quarantine_step(ACTION)
        self.assertIsNotNone(step)
        self.assertIn("{check}", help_text, "`check` is a real action of `incierge quarantine`")
        self.assertRegex(step, r"args=\(quarantine check\b")
        flags = used_flags(step)
        self.assertTrue({"--repo", "--sha", "--check"} <= flags)
        self.assertEqual(flags - cli_flags(help_text), set(), "the action passes a flag the CLI does not have")
        # every input that maps to a flag is mapped to a flag the CLI has
        for name in ("sha", "range", "patch", "repo", "isolation", "oracles"):
            self.assertIn("--" + name, cli_flags(help_text))
            self.assertIn("--" + name, flags)

    def test_the_flags_parse_end_to_end(self):
        from incierge.cli import main
        seen = {}

        def fake(repo, **kw):
            seen.update(repo=repo, **kw)
            return {"rc": 0, "state": "pass", "items": []}

        with patch("incierge.quarantine.quarantine_check", fake), patch("incierge.oracles.oracle_stage", lambda *a, **k: None):
            rc = main(["quarantine", "check", "--repo", "R", "--isolation", "off", "--sha", "S", "--check", "c1", "--check", "c2", "--oracles"])
        self.assertEqual(rc, 0)
        self.assertEqual((seen["repo"], seen["sha"], seen["checks"], seen["isolation"]), ("R", "S", ["c1", "c2"], "off"))

    # ---- negative controls: the checks must notice a broken manifest ----
    def test_negative_flag_not_in_cli_is_noticed(self):
        _, help_text = cli_quarantine_help()
        mutated = ACTION.replace("--isolation", "--no-such-flag")
        self.assertNotEqual(used_flags(quarantine_step(mutated)) - cli_flags(help_text), set())

    def test_negative_unknown_subcommand_is_noticed(self):
        mutated = ACTION.replace("quarantine check", "quarantine bogus")
        self.assertIsNone(quarantine_step(mutated))

    def test_negative_missing_shell_is_noticed(self):
        mutated = ACTION.replace("      shell: bash\n", "", 1)
        self.assertEqual(len(run_steps_without_shell(mutated)), 1)

    def test_negative_undeclared_input_is_noticed(self):
        mutated = ACTION.replace("inputs.sha }}", "inputs.nope }}")
        self.assertIn("nope", referenced_inputs(mutated) - set(input_names(mutated)))

    def test_negative_non_composite_is_noticed(self):
        self.assertNotEqual(runs_using(ACTION.replace("using: composite", "using: node20")), "composite")


# ---- release.yml helpers ----

def jobs(text):
    """job id -> block text, for the jobs under `jobs:` (indent 2)."""
    body = text.split("\njobs:\n", 1)[1]
    parts = re.split(r"^  ([A-Za-z0-9_-]+):\s*$", body, flags=re.M)
    return {parts[i]: parts[i + 1] for i in range(1, len(parts), 2)}


def needs(block):
    m = re.search(r"^    needs:\s*(.+)$", block, re.M)
    return set(re.findall(r"[A-Za-z0-9_-]+", m.group(1))) if m else set()


def crate_job_problems(text):
    problems = []
    js = jobs(text)
    crate = [k for k, v in js.items() if "cargo publish -p incierge-kernel" in v]
    pypi = [k for k, v in js.items() if "pypa/gh-action-pypi-publish" in v]
    if len(crate) != 1 or len(pypi) != 1:
        return ["expected exactly one crates.io job and one PyPI job, got %s / %s" % (crate, pypi)]
    c, p = js[crate[0]], js[pypi[0]]
    if crate[0] in needs(p):
        problems.append("PyPI job needs the crates.io job")
    if needs(c):
        problems.append("crates.io job has needs")
    for k, v in js.items():
        if k != crate[0] and crate[0] in needs(v):
            problems.append("job %s needs the crates.io job" % k)
    if not re.search(r"^      id-token:\s*write\s*$", c, re.M) or not re.search(r"^      contents:\s*read\s*$", c, re.M):
        problems.append("crates.io job lacks id-token: write / contents: read")
    if not re.search(r"uses:\s*rust-lang/crates-io-auth-action@\S+", c):
        problems.append("crates.io job does not use crates-io-auth-action")
    if not re.search(r"^    continue-on-error:\s*true\s*$", c, re.M):
        problems.append("crates.io job is not continue-on-error")
    if "CARGO_REGISTRY_TOKEN" not in c:
        problems.append("token is not passed to cargo publish")
    return problems


class ReleaseWorkflow(unittest.TestCase):
    def test_crate_job_is_independent_of_pypi(self):
        self.assertEqual(crate_job_problems(RELEASE), [])

    def test_existing_jobs_are_still_there(self):
        self.assertTrue({"verify-and-universal", "build-native-wheels", "publish-to-pypi"} <= set(jobs(RELEASE)))
        self.assertEqual(needs(jobs(RELEASE)["publish-to-pypi"]), {"verify-and-universal", "build-native-wheels"})

    def test_negative_pypi_needing_the_crate_job_is_noticed(self):
        m = RELEASE.replace("needs: [verify-and-universal, build-native-wheels]",
                            "needs: [verify-and-universal, build-native-wheels, publish-crate]")
        self.assertTrue(any("PyPI job needs" in p for p in crate_job_problems(m)))

    def test_negative_crate_job_with_needs_is_noticed(self):
        m = RELEASE.replace("  publish-crate:\n", "  publish-crate:\n    needs: [publish-to-pypi]\n")
        self.assertTrue(any("crates.io job has needs" in p for p in crate_job_problems(m)))

    def test_negative_missing_oidc_permission_or_continue_on_error_is_noticed(self):
        self.assertTrue(crate_job_problems(RELEASE.replace("      id-token: write\n      contents: read\n\n    steps:\n      - name: Checkout repository\n        uses: actions/checkout@v4\n\n      - name: Install Rust", "      contents: read\n\n    steps:\n      - name: Checkout repository\n        uses: actions/checkout@v4\n\n      - name: Install Rust")))
        self.assertTrue(crate_job_problems(RELEASE.replace("    continue-on-error: true\n", "")))

    def test_negative_missing_crate_job_is_noticed(self):
        self.assertTrue(crate_job_problems(RELEASE.replace("cargo publish -p incierge-kernel", "true")))


if __name__ == "__main__":
    unittest.main()
