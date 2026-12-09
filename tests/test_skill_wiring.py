#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""`incierge install-hooks` wires the packaged SKILL.md as an agent skill (one command, no prompt, no network).

Three controls: written (pass), an edited skill file kept and a dry run writing nothing (the contract's fail side:
the file on disk is never replaced), and an unreadable packaged copy reported as unreadable and never as written
(unmeasurable).
"""
import json
import pathlib
import sys
import tempfile
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from incierge.harness import installer  # noqa: E402

SHIPPED = (SRC / "incierge" / "SKILL.md").read_text(encoding="utf-8")


class TestSkillWiring(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_pass_written_for_every_client(self):
        res = installer.install_client_hooks(self.root, targets=("all",))
        paths = {s["path"]: s["status"] for s in res["skills"]}
        self.assertEqual(paths, {".agents/skills/incierge/SKILL.md": "written", ".claude/skills/incierge/SKILL.md": "written"})
        for rel in paths:
            self.assertEqual((self.root / rel).read_text(encoding="utf-8"), SHIPPED)
            self.assertIn(rel, res["written_files"])
        again = installer.install_client_hooks(self.root, targets=("all",))
        self.assertEqual({s["status"] for s in again["skills"]}, {"unchanged"})

    def test_a_target_gets_only_its_own_skill_directory(self):
        res = installer.install_client_hooks(self.root, targets=("codex",))
        self.assertEqual([s["path"] for s in res["skills"]], [".agents/skills/incierge/SKILL.md"])
        self.assertFalse((self.root / ".claude").exists())

    def test_fail_side_an_edited_skill_file_is_never_replaced(self):
        mine = self.root / ".claude" / "skills" / "incierge" / "SKILL.md"
        mine.parent.mkdir(parents=True)
        mine.write_text("my own version\n", encoding="utf-8")
        res = installer.install_client_hooks(self.root, targets=("claude",))
        self.assertEqual(res["skills"][0]["status"], "kept_edited")
        self.assertEqual(mine.read_text(encoding="utf-8"), "my own version\n")

    def test_dry_run_writes_nothing_and_says_so(self):
        res = installer.install_client_hooks(self.root, targets=("all",), dry_run=True)
        self.assertEqual({s["status"] for s in res["skills"]}, {"dry_run"})
        self.assertEqual(list(self.root.iterdir()), [], "a dry run leaves the directory empty")

    def test_unmeasurable_unreadable_packaged_copy_is_not_reported_as_written(self):
        with mock.patch.object(pathlib.Path, "read_text", side_effect=OSError("gone")):
            res = installer.install_client_hooks(self.root, targets=("claude",), dry_run=True)
        self.assertEqual(res["skills"], [{"path": ".claude/skills/incierge/SKILL.md", "status": "unreadable"}])
        self.assertNotIn(".claude/skills/incierge/SKILL.md", res["written_files"])
        json.dumps(res)


if __name__ == "__main__":
    unittest.main()
