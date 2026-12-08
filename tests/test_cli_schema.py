#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""`incierge --schema`: generated from the real argparse parser, so it cannot drift.

Three controls: pass (the real parser is fully covered and every document is well formed), fail (a subcommand added
without coverage, or a flag the schema does not know, is caught) and unmeasurable (nothing to describe is an error,
never an empty schema that "passes").
"""
import argparse
import contextlib
import importlib.util
import io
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
from incierge import schema as sch  # noqa: E402
from incierge.cli import build_parser, main  # noqa: E402


def run(argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = main(argv)
    return rc, out.getvalue(), err.getvalue()


def help_flags(sub):
    """Every long flag `incierge <sub> --help` prints: an oracle independent of the schema code."""
    p = build_parser()
    for a in p._actions:
        if isinstance(a, argparse._SubParsersAction):
            return set(re.findall(r"(?<![\w-])(--[a-z][a-z-]*)", a.choices[sub].format_help())) - {"--help", "--schema"}  # --schema: the top-level flag that help text points to
    raise AssertionError("no subcommands")


class TestSchemaPass(unittest.TestCase):
    """Pass control: the shipped parser is covered completely and the document is well formed."""

    @classmethod
    def setUpClass(cls):
        cls.rc, cls.out, cls.err = run(["--schema"])
        cls.doc = json.loads(cls.out)

    def test_one_call_rc0_json_on_stdout_nothing_on_stderr(self):
        self.assertEqual(self.rc, 0)
        self.assertEqual(self.err, "")
        self.assertEqual(self.doc["$schema"], "https://json-schema.org/draft/2020-12/schema")

    def test_every_subcommand_has_input_output_and_exit_codes(self):
        names = sch.subcommand_names(build_parser())
        self.assertGreaterEqual(len(names), 15, "an empty list would pass vacuously")
        self.assertEqual(sorted(self.doc["x-subcommands"]), names)
        for n in names:
            entry = self.doc["x-subcommands"][n]
            for side in ("input", "output"):
                ref = entry[side]["$ref"]
                self.assertIn(ref.rsplit("/", 1)[1], self.doc["$defs"], (n, side))
            self.assertTrue(set(entry["exit_codes"]) >= {"0", "1", "2"} or n in sch.EXIT_CODE_NOTES, n)

    def test_exit_code_contract(self):
        codes = self.doc["x-exit-codes"]
        self.assertEqual(sorted(codes), ["0", "1", "2"])
        self.assertTrue(codes["0"].startswith("pass") and codes["1"].startswith("fail") and codes["2"].startswith("unmeasurable"))

    def test_every_flag_of_every_subcommand_is_in_the_input_schema(self):
        for n in self.doc["x-subcommands"]:
            props = self.doc["$defs"][n + "_input"]["properties"]
            missing = help_flags(n) - set(props)
            self.assertEqual(missing, set(), "%s: flags in --help but not in --schema" % n)

    def test_document_uses_only_supported_keywords_and_validates_samples(self):
        # the checker raises on a keyword it does not know, so this also checks the document is plain 2020-12
        quarantine_in = {"$ref": "#/$defs/quarantine_input", "$defs": self.doc["$defs"]}
        good = {"action": "check", "--repo": ".", "--sha": "HEAD", "--check": ["true"], "--prescription": True}
        self.assertEqual(ms.errors(good, quarantine_in), [])
        root = {"$defs": self.doc["$defs"]}
        for n in self.doc["x-subcommands"]:
            self.assertEqual(ms.errors({}, {"$ref": "#/$defs/%s_output" % n, "$defs": root["$defs"]}), [], n)
            for label, sub in self.doc["$defs"][n + "_output"]["x-stdout"].items():
                ms.errors("", dict(sub, **{}), root)  # raises on a keyword that is not draft 2020-12

    def test_single_subcommand_form(self):
        rc, out, _ = run(["--schema", "rollback"])
        self.assertEqual(rc, 0)
        doc = json.loads(out)
        self.assertIn("3", doc["x-subcommand"]["exit_codes"])

    def test_prescription_schema_inside_matches_the_file(self):
        file_doc = json.loads((SRC / "incierge" / "schemas" / "prescription.schema.json").read_text(encoding="utf-8"))
        inner = {k: v for k, v in file_doc.items() if k not in ("$schema", "$id")}
        self.assertEqual(self.doc["$defs"]["prescription"], inner)


class TestSchemaFail(unittest.TestCase):
    """Fail control: drift is caught."""

    def test_subcommand_added_without_schema_coverage_fails(self):
        p = build_parser()
        sub = next(a for a in p._actions if isinstance(a, argparse._SubParsersAction))
        sub.add_parser("brand-new", help="added without coverage")
        with self.assertRaises(ValueError) as cm:
            sch.build_schema(p)
        self.assertIn("brand-new", str(cm.exception))

    def test_output_entry_for_a_removed_subcommand_fails(self):
        saved = dict(sch.OUTPUTS)
        sch.OUTPUTS["ghost"] = {"text": sch._TEXT}
        try:
            with self.assertRaises(ValueError):
                sch.build_schema(build_parser())
        finally:
            sch.OUTPUTS.clear()
            sch.OUTPUTS.update(saved)

    def test_a_new_flag_appears_in_the_schema_without_editing_schema_py(self):
        p = build_parser()
        sub = next(a for a in p._actions if isinstance(a, argparse._SubParsersAction))
        sub.choices["gate"].add_argument("--brand-new-flag", type=int, default=3, help="x")
        prop = sch.build_schema(p)["$defs"]["gate_input"]["properties"]["--brand-new-flag"]
        self.assertEqual((prop["type"], prop["default"]), ("integer", 3))

    def test_input_schema_rejects_an_unknown_flag_and_a_missing_required(self):
        doc = sch.build_schema(build_parser())
        wrap = {"$ref": "#/$defs/rollback_input", "$defs": doc["$defs"]}
        self.assertNotEqual(ms.errors({"--probe": "true", "--bogus": 1}, wrap), [])
        self.assertNotEqual(ms.errors({"--repo": "."}, wrap), [], "--probe is required")
        self.assertEqual(ms.errors({"--probe": "true"}, wrap), [])


class TestSchemaUnmeasurable(unittest.TestCase):
    """Unmeasurable control: nothing to describe is an error, never an empty pass."""

    def test_unknown_subcommand_is_rc2_with_nothing_on_stdout(self):
        rc, out, err = run(["--schema", "no-such-subcommand"])
        self.assertEqual((rc, out), (2, ""))
        self.assertIn("unknown subcommand", err)

    def test_extra_arguments_are_rc2(self):
        rc, out, _ = run(["--schema", "gate", "extra"])
        self.assertEqual((rc, out), (2, ""))

    def test_a_parser_without_subcommands_is_an_error_not_an_empty_schema(self):
        with self.assertRaises(ValueError):
            sch.build_schema(argparse.ArgumentParser(prog="x"))


if __name__ == "__main__":
    unittest.main()
