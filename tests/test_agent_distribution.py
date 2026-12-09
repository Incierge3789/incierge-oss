#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""The agent-facing distribution surface: server.json (MCP Registry), SKILL.md and llms.txt.

Each checker returns ("pass" | "fail" | "unmeasurable", problems). Three controls per checker: the shipped file
passes, a deliberately broken copy fails, and a file that cannot be read or has nothing to check is unmeasurable
(never a pass). No network: the registry schema is a vendored, pruned copy in tests/fixtures.
"""
import argparse
import importlib.util
import json
import pathlib
import re
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))


def _load(name):
    spec = importlib.util.spec_from_file_location(name, str(pathlib.Path(__file__).resolve().parent / (name + ".py")))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


ms = _load("_minischema")
from incierge import __version__  # noqa: E402
from incierge.cli import build_parser  # noqa: E402
from incierge.guard.mcp_server import GUARD_TOOLS_SCHEMA  # noqa: E402

REGISTRY_SCHEMA = ROOT / "tests" / "fixtures" / "mcp_server.schema.min.json"
REMOTE = {"type": "streamable-http", "url": "https://incierge.jp/mcp"}
# the developer-runtime vocabulary SKILL.md may use, and what the package really implements of it
ALLOWED_TERMS = {"Patch Quarantine", "Worktree Isolation", "Rollback", "Guard MCP", "Falsification Probe",
                 "Blind Diff Check", "Scoped State Spine", "Workspace GC"}
NOT_IMPLEMENTED_TERMS = {"Self-Healing Mesh"}   # a name the package does not implement
# Spelled with one character in a class so that this file does not itself contain the words it forbids.
FORBIDDEN = [r"\bG[i]ri\b", r"n[e]motek", r"a[e]gis", r"\bD-\d{3,}\b", r"decision_l[o]g", r"d[o]ctrine", r"\bspr[i]nt\b",
             r"\bl[e]dger\b", r"ask_g[i]ri", r"zero-h[u]man", r"7 Bl[o]cking", r"Bl[o]cking Condition", r"\bpan[e]l\b", r"c[o]rrigib"]


def read(path):
    try:
        return pathlib.Path(path).read_text(encoding="utf-8")
    except OSError:
        return None


def subcommands():
    for a in build_parser()._actions:
        if isinstance(a, argparse._SubParsersAction):
            return {n: p for n, p in a.choices.items()}
    return {}


# ---------------------------------------------------------------- server.json

def check_server_json(text, schema_text, pyproject_text):
    if not text or not schema_text or not pyproject_text:
        return "unmeasurable", ["server.json, the vendored registry schema or pyproject.toml is missing or empty"]
    try:
        doc, schema = json.loads(text), json.loads(schema_text)
    except ValueError as exc:
        return "unmeasurable", ["not parseable: %s" % exc]
    problems = ms.errors(doc, schema)
    if doc.get("remotes") != [REMOTE]:
        problems.append("remotes must be exactly %s" % json.dumps([REMOTE]))
    pkgs = doc.get("packages") or []
    if len(pkgs) != 1:
        return ("fail", problems + ["expected exactly one local stdio package"])
    pkg = pkgs[0]
    name = re.search(r'^name\s*=\s*"([^"]+)"', pyproject_text, re.M).group(1)
    version = re.search(r'^version\s*=\s*"([^"]+)"', pyproject_text, re.M).group(1)
    if pkg.get("registryType") != "pypi" or pkg.get("identifier") != name:
        problems.append("package must be the pypi package %r" % name)
    if pkg.get("transport") != {"type": "stdio"}:
        problems.append("local package transport must be stdio")
    if {doc.get("version"), pkg.get("version"), __version__} != {version}:
        problems.append("version differs between server.json, the package entry, pyproject.toml and incierge.__version__")
    values = [a.get("value") for a in (pkg.get("runtimeArguments") or []) + (pkg.get("packageArguments") or [])]
    if values != ["--from", name, "incierge", "guard-mcp"]:
        problems.append("the stdio command must be `uvx --from %s incierge guard-mcp`, got %r" % (name, values))
    if "guard-mcp" not in subcommands():
        problems.append("guard-mcp is not a subcommand of the CLI")
    return ("fail" if problems else "pass"), problems


class TestServerJson(unittest.TestCase):
    def setUp(self):
        self.text = read(ROOT / "server.json")
        self.schema = read(REGISTRY_SCHEMA)
        self.pyproject = read(ROOT / "pyproject.toml")

    def test_pass_shipped_server_json(self):
        self.assertEqual(check_server_json(self.text, self.schema, self.pyproject), ("pass", []))

    def test_pass_lists_both_the_local_and_the_remote_descriptor(self):
        doc = json.loads(self.text)
        self.assertEqual(doc["remotes"], [REMOTE])
        self.assertEqual(doc["packages"][0]["transport"], {"type": "stdio"})

    def test_fail_each_break(self):
        base = json.loads(self.text)

        def broken(mutate):
            d = json.loads(json.dumps(base))
            mutate(d)
            return check_server_json(json.dumps(d), self.schema, self.pyproject)

        cases = {
            "no remotes": lambda d: d.pop("remotes"),
            "remote url changed": lambda d: d["remotes"][0].update(url="https://example.invalid/mcp"),
            "remote type changed": lambda d: d["remotes"][0].update(type="sse"),
            "description over the registry limit": lambda d: d.update(description="x" * 101),
            "no name": lambda d: d.pop("name"),
            "bad name": lambda d: d.update(name="no-namespace"),
            "stdio package dropped": lambda d: d.update(packages=[]),
            "package transport not stdio": lambda d: d["packages"][0].update(transport={"type": "streamable-http", "url": "https://x"}),
            "version drift": lambda d: d.update(version="0.0.1"),
            "wrong subcommand": lambda d: d["packages"][0]["packageArguments"][0].update(value="no-such-command"),
            "latest version": lambda d: d["packages"][0].update(version="latest"),
        }
        for label, mutate in cases.items():
            res, why = broken(mutate)
            self.assertEqual(res, "fail", "%s should fail: %s" % (label, why))
            self.assertTrue(why, label)

    def test_unmeasurable_is_never_pass(self):
        self.assertEqual(check_server_json(None, self.schema, self.pyproject)[0], "unmeasurable")
        self.assertEqual(check_server_json("", self.schema, self.pyproject)[0], "unmeasurable")
        self.assertEqual(check_server_json("{not json", self.schema, self.pyproject)[0], "unmeasurable")
        self.assertEqual(check_server_json(self.text, None, self.pyproject)[0], "unmeasurable")

    def test_an_unsupported_schema_keyword_is_an_error_not_a_pass(self):
        with self.assertRaises(ValueError):
            ms.errors({}, {"type": "object", "patternProperties": {"x": {}}})


# ---------------------------------------------------------------- llms.txt

def check_llms(text):
    if not text or not text.strip():
        return "unmeasurable", ["llms.txt is missing or empty"]
    problems = []
    tools = set(re.findall(r"`(incierge_[a-z_]+)`", text))
    real = {t["name"] for t in GUARD_TOOLS_SCHEMA}
    if tools != real:
        problems.append("tool list differs from the Guard MCP: %s" % sorted(tools ^ real))
    if '"args": ["--from", "incierge", "incierge", "guard-mcp"]' not in text:
        problems.append("the MCP config snippet is not the server.json command")
    if "SKILL.md" not in text or "--schema" not in text:
        problems.append("SKILL.md / --schema are not linked")
    return ("fail" if problems else "pass"), problems


class TestLlmsTxt(unittest.TestCase):
    def test_pass(self):
        self.assertEqual(check_llms(read(ROOT / "llms.txt")), ("pass", []))

    def test_fail(self):
        t = read(ROOT / "llms.txt")
        self.assertEqual(check_llms(t.replace("`incierge_sandbox_evaluate`", "`incierge_gone`"))[0], "fail")
        self.assertEqual(check_llms(t.replace("[Agent skill (SKILL.md)](SKILL.md)", ""))[0], "fail")

    def test_unmeasurable(self):
        self.assertEqual(check_llms(None)[0], "unmeasurable")
        self.assertEqual(check_llms("  \n")[0], "unmeasurable")


# ---------------------------------------------------------------- SKILL.md

FENCE = re.compile(r"^```(bash|sh)\n(.*?)^```$", re.S | re.M)
INCIERGE_CMD = re.compile(r"incierge\s+(?:--schema|--version|([a-z][a-z-]*))((?:\s+[^\n]*)?)")


def check_skill(text, packaged_copy=None):
    if not text or not text.strip():
        return "unmeasurable", ["SKILL.md is missing or empty"]
    m = re.match(r"---\n(.*?)\n---\n", text, re.S)
    if not m:
        return "unmeasurable", ["no YAML frontmatter: cannot be read as a skill"]
    front = dict(re.findall(r"^([a-z]+):\s*(.+)$", m.group(1), re.M))
    problems = []
    if front.get("name") != "incierge":
        problems.append("frontmatter name must be 'incierge'")
    if len(front.get("description", "")) < 40:
        problems.append("frontmatter description is missing or too short")
    subs = subcommands()
    seen = 0
    for _lang, block in FENCE.findall(text):
        for line in block.splitlines():
            if "uvx" in line and "incierge" in line and "<subcommand>" not in line:
                seen += 1
                mm = re.search(r"uvx --from incierge incierge\s+([a-z][a-z-]*|--schema|--version)", line)
                if not mm:
                    problems.append("not a one-shot uvx command: %s" % line.strip())
                    continue
                sub = mm.group(1)
                if sub.startswith("--"):
                    continue
                if sub not in subs:
                    problems.append("unknown subcommand %r in: %s" % (sub, line.strip()))
                    continue
                known = set(re.findall(r"(?<![\w-])(--[a-z][a-z-]*)", subs[sub].format_help())) | {"--help"}
                args_only = re.sub(r"\"[^\"]*\"|'[^']*'", "", line.split(sub, 1)[1])   # quoted check commands are not flags
                for flag in re.findall(r"(?<![\w-])(--[a-z][a-z-]*)", args_only):
                    if flag not in known:
                        problems.append("%s has no flag %s" % (sub, flag))
    if seen < 8:
        return "unmeasurable", ["only %d uvx commands found: too few to be a measurement" % seen]
    for term in ALLOWED_TERMS:
        if term not in text:
            problems.append("missing vocabulary term %r" % term)
    for term in NOT_IMPLEMENTED_TERMS:
        if term.lower() in text.lower():
            problems.append("%r is not implemented by the package and must not be documented" % term)
    for rx in FORBIDDEN:
        if re.search(rx, text, re.I):
            problems.append("forbidden vocabulary: %s" % rx)
    if packaged_copy is not None and packaged_copy != text:
        problems.append("the copy shipped inside the package differs from SKILL.md")
    return ("fail" if problems else "pass"), problems


class TestSkillMd(unittest.TestCase):
    def setUp(self):
        self.text = read(ROOT / "SKILL.md")
        self.packaged = read(SRC / "incierge" / "SKILL.md")

    def test_pass(self):
        self.assertEqual(check_skill(self.text, self.packaged), ("pass", []))

    def test_the_package_data_config_ships_it(self):
        py = read(ROOT / "pyproject.toml")
        self.assertRegex(py, r'(?s)\[tool\.setuptools\.package-data\].*"SKILL\.md".*"schemas/\*\.json"')

    def test_fail_each_break(self):
        t = self.text
        cases = {
            "unknown subcommand": t.replace("uvx --from incierge incierge quarantine check", "uvx --from incierge incierge quarantin check", 1),
            "unknown flag": t.replace("--patch change.diff", "--patchfile change.diff", 1),
            "unimplemented term": t + "\nUse the Self-Healing Mesh after every run.\n",
            "forbidden word": t + "\nSee the decision_log.\n",
            "wrong name": t.replace("name: incierge", "name: other", 1),
            "not one-shot": t.replace("uvx --from incierge incierge gate", "uvx incierge gate", 1),
            "missing term": t.replace("Falsification Probe", "Proof Probe"),
        }
        for label, mutated in cases.items():
            res, why = check_skill(mutated, mutated)
            self.assertEqual(res, "fail", "%s should fail: %s" % (label, why))
        self.assertEqual(check_skill(self.text, self.text + "x")[0], "fail", "a stale packaged copy")

    def test_unmeasurable_is_never_pass(self):
        self.assertEqual(check_skill(None)[0], "unmeasurable")
        self.assertEqual(check_skill("# no frontmatter\n")[0], "unmeasurable")
        self.assertEqual(check_skill("---\nname: incierge\ndescription: " + "d" * 60 + "\n---\nno commands at all\n")[0], "unmeasurable")


if __name__ == "__main__":
    unittest.main()
