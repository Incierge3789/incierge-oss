#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""tests/test_open_core_subsystems.py — Rule-5 Falsifiable Tests for Open-Core v0.2.0.

Covers all 6 full-edition autonomous subsystems with explicit positive and negative controls:
1. `incierge.capacity.router` (6-runner terrain-first router & cross-family Fan-In)
2. `incierge.review.contract` (3-bucket budget, 3-round cap, pair catch-up, non-consuming handshake failures)
3. `incierge.harness.hook_chain` & `installer` (venv stripping, PreToolUse fail-closed, 4-client hook wiring)
4. `incierge.guard.mcp_server` (12-tool Guard MCP JSON-RPC 2.0, hash-chained approval record, question gate)
5. `incierge.loop.engine` (`diff_compute`, HMAC `SliceDispatchToken`, `Scout -> Build`, `post_merge_gate`, `mahoraga_scan`)
6. `incierge.kernel.bridge` & `LocalOpenAIAdapter`
"""
from __future__ import annotations

import io
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

SRC = pathlib.Path(__file__).resolve().parent.parent / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from incierge.adapter import LocalOpenAIAdapter, ModelRequest, Message, get_adapter
from incierge.capacity.router import (
    NodePhysicalTerrain,
    VendorTierBucket,
    default_six_runner_buckets,
    select_fanin_reviewers,
    select_fanout_slice_pack,
)
from incierge.guard.mcp_server import (
    append_decision_record,
    handle_guard_jsonrpc,
    check_edit_safety,
    evaluate_question_text,
    run_guard_mcp_server,
    verify_decision_hash_chain,
)
from incierge.harness.hook_chain import run_hook_event, strip_venv_env
from incierge.harness.installer import install_client_hooks
from incierge.kernel.bridge import find_rust_kernel_binary, kernel_status, run_kernel_diff_compute, run_kernel_mahoraga_scan
from incierge.loop.engine import (
    diff_compute,
    gate_authorize,
    mahoraga_scan,
    mahoraga_verify_class,
    post_merge_gate,
    slice_dispatch,
    verify_dispatch_token,
)
from incierge.review.contract import (
    ReviewLaunchRecord,
    classify_review_outcome,
    evaluate_review_admission,
    tag_bucket,
)


class TestOpenCoreSubsystems(unittest.TestCase):
    """Positive control and negative control suite for Open-Core v0.2.0 subsystems."""

    def test_capacity_router_fanout_and_cross_family_fanin(self) -> None:
        now = 1_800_000_000
        terrain = NodePhysicalTerrain(
            node_id="host-a",
            ram_gb=64,
            cpu_cores=12,
            max_concurrent_sessions=6,
            active_sessions=2,
            available_ram_mb=16384,
        )
        buckets = default_six_runner_buckets(now_epoch=now, local_models_served=False)

        # Negative control: normal Fan-Out spreads 3 slices across 3 distinct cloud vendors
        pack = select_fanout_slice_pack(["U-1", "U-2", "U-3"], terrain, buckets, now_epoch=now)
        self.assertEqual(len(pack), 3)
        self.assertEqual(len({p.vendor for p in pack}), 3)

        # Positive control: unserved local runners (`muse`, `gemma`) must NOT be assigned
        for p in pack:
            self.assertNotIn(p.vendor, ("muse", "gemma"))

        # Positive control: Fan-In excludes the primary author's family (`anthropic` / `claude`)
        fanin = select_fanin_reviewers("claude", buckets, required_count=2, now_epoch=now)
        self.assertEqual(len(fanin.reviewers), 2)
        self.assertNotIn("claude", fanin.reviewer_vendors())
        for r in fanin.reviewers:
            self.assertNotEqual(r.model_family, "anthropic")

        # Window reset recovery: exhausted bucket becomes available once `now >= reset_at_epoch`
        exhausted = VendorTierBucket(
            "claude", "frontier", "anthropic", 2, 0, 1000, 1000, 3600, now + 100, "claude-opus", "high"
        )
        self.assertEqual(exhausted.remaining_ratio(now), 0.0)
        self.assertEqual(exhausted.remaining_ratio(now + 101), 1.0)

    def test_cross_review_three_bucket_and_round_cap_controls(self) -> None:
        self.assertEqual(tag_bucket("plan_review-r1"), "plan_review")
        self.assertEqual(tag_bucket("close-review-r2"), "review")
        self.assertEqual(tag_bucket("smoke-probe"), "other")

        # Positive control: short timeout (<300s) rejected before consuming round
        short_dec = evaluate_review_admission([], "S-1", "review-r1", "codex", requested_timeout_s=180)
        self.assertFalse(short_dec.allowed)
        self.assertIn("contract_violation", short_dec.reason)

        # Negative control: auto_floor raises 180s to 300s and admits
        floored = evaluate_review_admission(
            [], "S-1", "review-r1", "codex", requested_timeout_s=180, auto_floor_timeout=True
        )
        self.assertTrue(floored.allowed)
        self.assertEqual(floored.effective_timeout_s, 300)

        # Handshake failures do NOT consume rounds; pair catch-up in r3 is allowed; r4 is blocked
        history = [
            ReviewLaunchRecord("S-1", "review-r1", "codex", "tool_handshake_failed"),
            ReviewLaunchRecord("S-1", "review-r1", "codex", "completed"),
            ReviewLaunchRecord("S-1", "review-r1", "cursor", "completed"),
            ReviewLaunchRecord("S-1", "review-r2", "codex", "completed"),
            ReviewLaunchRecord("S-1", "review-r3", "codex", "completed"),
        ]
        # Pair catch-up in r3 by cursor must be allowed
        catchup = evaluate_review_admission(history, "S-1", "review-r3", "cursor")
        self.assertTrue(catchup.allowed)
        self.assertIn("pair_vendor_catchup", catchup.reason)

        # Positive control: round 4 after 3 rounds consumed must be blocked
        history.append(ReviewLaunchRecord("S-1", "review-r3", "cursor", "completed"))
        r4_dec = evaluate_review_admission(history, "S-1", "review-r4", "agy")
        self.assertFalse(r4_dec.allowed)
        self.assertIn("subject_cap_reached", r4_dec.reason)

        self.assertEqual(
            classify_review_outcome(1, "", "code-mode host exited during handshake"),
            "tool_handshake_failed",
        )

    def test_hook_chain_venv_strip_fail_closed_and_installer(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            fake_venv = root / "fake_venv"
            (fake_venv / "bin").mkdir(parents=True)
            (fake_venv / "pyvenv.cfg").write_text("home = /usr/bin\n", encoding="utf-8")

            dirty_env = {
                "VIRTUAL_ENV": str(fake_venv),
                "PATH": f"{fake_venv / 'bin'}{os.pathsep}/usr/bin",
                "GIT_DIR": "/tmp/other_git",
            }
            cleaned = strip_venv_env(dirty_env)
            # Positive control: venv bin and GIT_DIR removed
            self.assertNotIn("VIRTUAL_ENV", cleaned)
            self.assertNotIn("GIT_DIR", cleaned)
            self.assertEqual(cleaned["PATH"], "/usr/bin")

            # Fail-closed PreToolUse vs non-blocking PostToolUse on broken hook command (rc=1)
            settings_path = root / "settings.json"
            settings_path.write_text(
                json.dumps(
                    {
                        "hooks": {
                            "PreToolUse": [
                                {"matcher": "Bash", "hooks": [{"type": "command", "command": "exit 1"}]}
                            ],
                            "PostToolUse": [
                                {"matcher": "Bash", "hooks": [{"type": "command", "command": "exit 1"}]}
                            ],
                        }
                    }
                ),
                encoding="utf-8",
            )
            pre_dec = run_hook_event(
                "PreToolUse", settings_path, tool_name="run_command", tool_args={"CommandLine": "ls"}
            )
            self.assertFalse(pre_dec.allowed)
            self.assertEqual(pre_dec.canonical_tool_name, "Bash")

            post_dec = run_hook_event(
                "PostToolUse", settings_path, tool_name="run_command", tool_args={"CommandLine": "ls"}
            )
            self.assertTrue(post_dec.allowed)
            self.assertEqual(len(post_dec.warnings), 1)

            # Installer wires all 4 client ecosystems
            inst = install_client_hooks(root, targets=["all"])
            self.assertEqual(inst["targets"], ["antigravity", "claude", "codex", "cursor"])
            self.assertTrue((root / ".claude" / "settings.json").is_file())
            self.assertTrue((root / ".cursor" / "mcp.json").is_file())
            self.assertTrue((root / ".codex" / "config.toml").is_file())
            self.assertTrue((root / ".agents" / "mcp_config.json").is_file())

    def test_guard_mcp_decision_chain_and_question_gate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            # Positive control: protected path `policy/purpose.md` blocked before decision approval
            blocked = check_edit_safety(root, "policy/purpose.md")
            self.assertFalse(blocked["allowed"])

            # Negative control: unprotected path `src/app.py` allowed immediately
            unprot = check_edit_safety(root, "src/app.py")
            self.assertTrue(unprot["allowed"])

            # Record approval -> protected path becomes allowed and hash chain validates
            rec1 = append_decision_record(root, "policy/purpose.md", "Approve purpose canon update")
            rec2 = append_decision_record(root, "ARCHITECTURE.md", "Approve architecture doc")
            self.assertNotEqual(rec1["prev"], rec2["prev"])
            chain = verify_decision_hash_chain(root / "docs" / "decision_log.jsonl")
            self.assertTrue(chain["valid"])
            self.assertEqual(chain["count"], 2)
            self.assertTrue(check_edit_safety(root, "policy/purpose.md")["allowed"])

            # Positive control: tampering with decision_log.jsonl breaks hash chain and blocks edit
            ledger_file = root / "docs" / "decision_log.jsonl"
            ledger_file.write_text(
                ledger_file.read_text(encoding="utf-8").replace("Approve architecture doc", "Tampered"),
                encoding="utf-8",
            )
            broken_chain = verify_decision_hash_chain(ledger_file)
            self.assertFalse(broken_chain["valid"])
            self.assertFalse(check_edit_safety(root, "policy/purpose.md")["allowed"])

            # Question evaluator positive & negative controls
            bad_q = evaluate_question_text("修正完了しました。このまま進めてもよいですか？")
            self.assertFalse(bad_q["allowed"])
            good_msg = evaluate_question_text("修正とテストを完了しました。")
            self.assertTrue(good_msg["allowed"])
            gate_q = evaluate_question_text("PyPI upload の外部公開承認を実行しますか？")
            self.assertTrue(gate_q["allowed"])
            self.assertEqual(gate_q["gate_condition"], "external_publish_final_step")

            # Full JSON-RPC stdio roundtrip over Guard MCP
            rpc_in = io.StringIO(
                "\n".join([
                    json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}),
                    json.dumps({
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "tools/call",
                        "params": {
                            "name": "incierge_sandbox_evaluate",
                            "arguments": {"command": "rm -rf /"},
                        },
                    }),
                ])
                + "\n"
            )
            rpc_out = io.StringIO()
            run_guard_mcp_server(repo_root=root, in_stream=rpc_in, out_stream=rpc_out)
            responses = [json.loads(ln) for ln in rpc_out.getvalue().splitlines() if ln.strip()]
            self.assertEqual(
                sorted(t["name"] for t in responses[0]["result"]["tools"]),
                sorted([
                    "incierge_check_edit_safety", "incierge_record_decision", "incierge_precommit_check",
                    "incierge_evaluate_question", "incierge_evaluate_zero_touch_gate", "incierge_govern_tool_call",
                    "incierge_spine_project", "incierge_blind_check_verify", "incierge_sandbox_evaluate",
                    "incierge_spec_coverage", "incierge_workspace_gc_plan", "incierge_falsify",
                ]),
            )
            self.assertEqual(len(responses[0]["result"]["tools"]), 12)
            self.assertTrue(responses[1]["result"]["isError"])

    def test_native_loop_scout_build_post_merge_revert_and_mahoraga(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            cond_path = root / "docs" / "outcome_contracts" / "conditions.jsonl"
            cond_path.parent.mkdir(parents=True, exist_ok=True)

            # Positive control: empty conditions ledger raises ValueError (fail-closed)
            cond_path.write_text("", encoding="utf-8")
            with self.assertRaises(ValueError):
                diff_compute(root, conditions_path=cond_path)

            cond_rows = [
                {"condition_id": "OC-OK", "title": "Already green", "probe_cmd": "true", "write_files": ["a.py"]},
                {"condition_id": "OC-SCOUT", "title": "Unknown files", "probe_cmd": "false", "write_files": []},
                {"condition_id": "OC-B1", "title": "Build 1", "probe_cmd": "false", "write_files": ["src/x.py"]},
                {"condition_id": "OC-B2", "title": "Overlapping", "probe_cmd": "false", "write_files": ["src/x.py"]},
                {"condition_id": "OC-PROT", "title": "Unapproved policy", "probe_cmd": "false", "write_files": ["policy/p.md"]},
            ]
            cond_path.write_text("\n".join(json.dumps(r) for r in cond_rows) + "\n", encoding="utf-8")

            drep = diff_compute(root, conditions_path=cond_path)
            self.assertEqual(drep.satisfied_count, 1)
            self.assertEqual(drep.unmet_count, 4)

            plan = slice_dispatch(root, drep.candidates, total_slots=4, now_epoch=1_800_000_000)
            stages = {t.unit_key: t.stage for t in plan.dispatched}
            self.assertEqual(stages["OC-SCOUT"], "scout")
            self.assertEqual(stages["OC-B1"], "build")
            self.assertIn("OC-B2", plan.deferred_overlap)
            self.assertEqual(plan.refused_gate[0]["condition_id"], "OC-PROT")

            # Token HMAC verification: Scout cannot write; Build cannot write outside scope; tampered sig rejected
            scout_tok = [t for t in plan.dispatched if t.unit_key == "OC-SCOUT"][0]
            build_tok = [t for t in plan.dispatched if t.unit_key == "OC-B1"][0]
            self.assertFalse(verify_dispatch_token(root, scout_tok, target_write_file="src/x.py", now_epoch=1_800_000_010)["valid"])
            self.assertTrue(verify_dispatch_token(root, build_tok, target_write_file="src/x.py", now_epoch=1_800_000_010)["valid"])
            self.assertFalse(verify_dispatch_token(root, build_tok, target_write_file="src/other.py", now_epoch=1_800_000_010)["valid"])

            # Recurring-defect scan + dual-control class verification
            obs_path = root / "docs" / "observations.jsonl"
            obs_path.write_text(
                "\n".join([
                    json.dumps({"defect_class": "environment", "reason_code": "dns", "tolerance": "environment"}),
                    json.dumps({"defect_class": "sandbox", "reason_code": "subshell_bypass", "write_files": ["src/s.py"]}),
                    json.dumps({"defect_class": "sandbox", "reason_code": "subshell_bypass", "write_files": ["src/s.py"]}),
                ])
                + "\n",
                encoding="utf-8",
            )
            mrep = mahoraga_scan(obs_path, threshold=2)
            self.assertEqual(mrep.tolerated_environment_count, 1)
            self.assertEqual(mrep.promoted_count, 1)

            # Valid antibody: positive control fails (exit 1), negative control passes (exit 0)
            v_ok = mahoraga_verify_class(root, "sandbox::subshell_bypass", "false", "true")
            self.assertTrue(v_ok.passed)
            # Tautological detector (positive control stays exit 0) MUST fail verification!
            v_taut = mahoraga_verify_class(root, "sandbox::subshell_bypass", "true", "true")
            self.assertFalse(v_taut.passed)

            # post_merge_gate auto-reverts a broken commit
            git_dir = root / "git_repo"
            git_dir.mkdir()
            subprocess.run(["git", "init"], cwd=git_dir, check=True, capture_output=True)
            subprocess.run(["git", "config", "user.email", "dev@example.com"], cwd=git_dir, check=True)
            subprocess.run(["git", "config", "user.name", "Test Runner"], cwd=git_dir, check=True)
            f_app = git_dir / "val.txt"
            f_app.write_text("good\n", encoding="utf-8")
            subprocess.run(["git", "add", "val.txt"], cwd=git_dir, check=True)
            subprocess.run(
                ["git", "-c", "core.hooksPath=/dev/null", "-c", "commit.gpgsign=false", "commit", "-m", "init good"],
                cwd=git_dir, check=True, capture_output=True,
            )

            f_app.write_text("broken\n", encoding="utf-8")
            subprocess.run(["git", "add", "val.txt"], cwd=git_dir, check=True)
            subprocess.run(
                ["git", "-c", "core.hooksPath=/dev/null", "-c", "commit.gpgsign=false", "commit", "-m", "bad slice"],
                cwd=git_dir, check=True, capture_output=True,
            )

            pm = post_merge_gate(git_dir, "grep -q '^good$' val.txt", auto_revert=True)
            self.assertFalse(pm["passed"])
            self.assertTrue(pm["reverted"])
            self.assertEqual(f_app.read_text(encoding="utf-8"), "good\n")

    def test_kernel_bridge_and_local_adapter(self) -> None:
        adp = get_adapter("muse")
        self.assertIsInstance(adp, LocalOpenAIAdapter)
        req = ModelRequest(model="muse-local", messages=[Message(role="user", content="ping")])
        self.assertEqual(adp.get_headers(req), {"Content-Type": "application/json"})
        self.assertFalse(LocalOpenAIAdapter.check_ram_guard(16))
        self.assertTrue(LocalOpenAIAdapter.check_ram_guard(128))

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            cpath = root / "conditions.jsonl"
            cpath.write_text('{"condition_id":"C-1","title":"t","probe_cmd":"true"}\n', encoding="utf-8")
            opath = root / "observations.jsonl"
            opath.write_text('{"defect_class":"d","reason_code":"r"}\n', encoding="utf-8")

            d_py = run_kernel_diff_compute(root, conditions_path=cpath, prefer_rust=False)
            self.assertEqual(d_py["backend"], "python_stdlib_fallback")
            self.assertEqual(d_py["satisfied_count"], 1)

            m_py = run_kernel_mahoraga_scan(opath, threshold=2, repo_root=root, prefer_rust=False)
            self.assertEqual(m_py["backend"], "python_stdlib_fallback")
            self.assertEqual(m_py["promoted_count"], 0)

            kstat = kernel_status(root)
            # The reported backend must follow from the reported binary, not merely be one of two names
            if kstat["rust_binary"]:
                self.assertEqual(kstat["active_backend"], "rust_native")
            else:
                self.assertEqual(kstat["active_backend"], "python_stdlib_fallback")

    def test_kernel_ignores_a_same_named_binary_on_path(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fake_dir = pathlib.Path(tmp) / "bin"
            fake_dir.mkdir()
            fake = fake_dir / "incierge-kernel"
            fake.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
            fake.chmod(0o755)
            saved = {k: os.environ.get(k) for k in ("PATH", "INCIERGE_KERNEL_BIN")}
            os.environ["PATH"] = str(fake_dir) + os.pathsep + os.environ.get("PATH", "")
            os.environ.pop("INCIERGE_KERNEL_BIN", None)
            real_access = os.access
            # Only the PATH fake counts as executable, so a repo build under target/ cannot
            # mask a PATH search: if the bridge looked at PATH it would return the fake.
            def only_fake(p, mode, *a, **k):
                return str(p) == str(fake) if mode == os.X_OK else real_access(p, mode, *a, **k)

            try:
                with mock.patch.object(os, "access", only_fake):
                    found = find_rust_kernel_binary(pathlib.Path(tmp))
            finally:
                for k, v in saved.items():
                    if v is None:
                        os.environ.pop(k, None)
                    else:
                        os.environ[k] = v
            self.assertNotEqual(found, fake)

    def test_rust_and_python_kernels_agree_when_the_binary_is_built(self) -> None:
        repo = pathlib.Path(__file__).resolve().parent.parent
        exe_name = "incierge-kernel.exe" if os.name == "nt" else "incierge-kernel"
        exe = repo / "target" / "debug" / exe_name
        if not exe.is_file():
            exe = repo / "target" / "release" / exe_name
        if not exe.is_file():
            self.skipTest("native kernel not built (cargo build); the Python engine is the fallback")
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            cpath = root / "conditions.jsonl"
            cpath.write_text(
                '{"condition_id":"A","probe_cmd":"true"}\n'
                '{"condition_id":"B","probe_cmd":"false","write_files":["x.py"]}\n'
                '{"condition_id":"C","probe_cmd":"exit 2"}\n',
                encoding="utf-8",
            )
            opath = root / "obs.jsonl"
            opath.write_text(
                '{"defect_class":"d","reason_code":"r"}\n{"defect_class":"d","reason_code":"r"}\n'
                '{"defect_class":"environment","reason_code":"n"}\n',
                encoding="utf-8",
            )
            saved = os.environ.get("INCIERGE_KERNEL_BIN")
            os.environ["INCIERGE_KERNEL_BIN"] = str(exe)
            try:
                rs_d = run_kernel_diff_compute(root, conditions_path=cpath, prefer_rust=True)
                py_d = run_kernel_diff_compute(root, conditions_path=cpath, prefer_rust=False)
                rs_m = run_kernel_mahoraga_scan(opath, 2, root, prefer_rust=True)
                py_m = run_kernel_mahoraga_scan(opath, 2, root, prefer_rust=False)
            finally:
                if saved is None:
                    os.environ.pop("INCIERGE_KERNEL_BIN", None)
                else:
                    os.environ["INCIERGE_KERNEL_BIN"] = saved
            self.assertEqual(rs_d["backend"], "rust_native")
            for rep in (rs_d, py_d, rs_m, py_m):
                rep.pop("backend")
            self.assertEqual(rs_d, py_d)
            self.assertEqual(rs_m, py_m)
            self.assertEqual(py_d["unmet_count"], 1)
            self.assertEqual(py_d["unmeasurable_count"], 1)

    def test_guard_precommit_check_runs_and_judges(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "ok.py").write_text("x = 1\n", encoding="utf-8")

            def call(files):
                rpc = handle_guard_jsonrpc(root, {
                    "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                    "params": {"name": "incierge_precommit_check", "arguments": {"files": files}},
                })
                self.assertNotIn("error", rpc, rpc)
                return rpc["result"]["isError"], json.loads(rpc["result"]["content"][0]["text"])

            is_err, body = call(["ok.py"])
            self.assertFalse(is_err)
            self.assertEqual(body["scanned_count"], 1)
            # A file that does not exist is unmeasurable, which must not read as a pass
            is_err, body = call(["ok.py", "missing.py"])
            self.assertTrue(is_err)
            self.assertEqual(len(body["unmeasurable"]), 1)
            # A protected path without an approval fails even when Rule 5 is clean
            (root / "policy").mkdir()
            (root / "policy" / "p.py").write_text("y = 2\n", encoding="utf-8")
            is_err, body = call(["policy/p.py"])
            self.assertTrue(is_err)
            self.assertEqual(len(body["protected_failures"]), 1)

    def test_shell_hook_payload_without_a_tool_name_is_judged(self) -> None:
        env = dict(os.environ, PYTHONPATH=str(SRC))
        base = [sys.executable, "-m", "incierge.harness.hook_runner", "--event", "PreToolUse", "--repo", "."]

        def run(payload):
            return subprocess.run(base, input=json.dumps(payload), text=True, capture_output=True, env=env)

        # Cursor-style beforeShellExecution payload: the command is top-level, no tool name
        self.assertEqual(run({"command": "git reset --hard HEAD~1"}).returncode, 2)
        self.assertEqual(run({"command": "git status --short"}).returncode, 0)
        # Claude-style payload still works
        self.assertEqual(
            run({"tool_name": "Bash", "tool_input": {"command": "git reset --hard HEAD~1"}}).returncode, 2
        )

    def test_installer_merges_into_existing_client_configs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / ".claude").mkdir()
            settings = root / ".claude" / "settings.json"
            settings.write_text(json.dumps({"permissions": {"allow": ["Bash(ls)"]}}), encoding="utf-8")
            (root / ".codex").mkdir()
            (root / ".codex" / "config.toml").write_text('model = "x"\n', encoding="utf-8")

            install_client_hooks(root, targets=["claude", "codex"])
            install_client_hooks(root, targets=["claude", "codex"])  # idempotent
            cfg = json.loads(settings.read_text(encoding="utf-8"))
            self.assertEqual(cfg["permissions"], {"allow": ["Bash(ls)"]})
            self.assertEqual(len(cfg["hooks"]["PreToolUse"]), 1)
            self.assertIn("incierge-guard", cfg["mcpServers"])
            toml = (root / ".codex" / "config.toml").read_text(encoding="utf-8")
            self.assertIn('model = "x"', toml)
            self.assertEqual(toml.count("[mcp_servers.incierge_guard]"), 1)

            # A config that is not valid JSON is refused, not overwritten
            settings.write_text("{not json", encoding="utf-8")
            with self.assertRaises(ValueError):
                install_client_hooks(root, targets=["claude"])
            self.assertEqual(settings.read_text(encoding="utf-8"), "{not json")

    def test_cli_reports_errors_instead_of_tracebacks(self) -> None:
        env = dict(os.environ, PYTHONPATH=str(SRC))
        with tempfile.TemporaryDirectory() as tmp:
            def run(*args):
                return subprocess.run(
                    [sys.executable, "-m", "incierge.cli", *args],
                    cwd=tmp, text=True, capture_output=True, env=env,
                )

            # no conditions ledger: unmeasurable, reported, not a traceback
            r = run("loop", "diff", "--python-only")
            self.assertEqual(r.returncode, 2)
            self.assertNotIn("Traceback", r.stderr)
            self.assertIn("ERROR", r.stderr)
            # build without write_files is refused cleanly
            r = run("loop", "authorize", "--stage", "build")
            self.assertEqual(r.returncode, 2)
            self.assertNotIn("Traceback", r.stderr)
            # verify-class has no default controls
            r = run("loop", "verify-class", "--class-key", "X")
            self.assertEqual(r.returncode, 2)
            self.assertIn("--positive-cmd", r.stderr)
            # and judges real controls both ways
            self.assertEqual(
                run("loop", "verify-class", "--class-key", "X", "--positive-cmd", "false", "--negative-cmd", "true").returncode,
                0,
            )
            self.assertEqual(
                run("loop", "verify-class", "--class-key", "X", "--positive-cmd", "true", "--negative-cmd", "true").returncode,
                1,
            )

    def test_decision_record_without_os_locking_fails_loudly(self) -> None:
        from unittest import mock

        import incierge.guard.mcp_server as guard_mod

        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(guard_mod, "fcntl", None), mock.patch.object(guard_mod, "msvcrt", None):
                with self.assertRaises(RuntimeError):
                    append_decision_record(pathlib.Path(tmp), "policy/x.md", "r")
            self.assertFalse((pathlib.Path(tmp) / "docs" / "decision_log.jsonl").exists())

    def test_windows_backslash_paths_and_cmd_hook_installer(self) -> None:
        """Positive and Negative control: Windows backslash paths & `.cmd` hook generation."""
        from unittest import mock

        import incierge.harness.installer as inst_mod
        from incierge.guard.mcp_server import is_protected_path

        self.assertTrue(is_protected_path("policy\\purpose.md"))
        self.assertFalse(is_protected_path("src\\incierge\\cli.py"))

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            with mock.patch.object(inst_mod.os, "name", "nt"):
                res = install_client_hooks(
                    root,
                    targets=("claude", "cursor", "codex"),
                    python_executable=r"C:\Tools\venv\Scripts\python.exe",
                )
            self.assertTrue(any(f.endswith("pre_tool_use_gate.cmd") for f in res["written_files"]))
            claude_cfg = json.loads((root / ".claude" / "settings.json").read_text(encoding="utf-8"))
            pre_cmd = claude_cfg["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
            self.assertTrue(pre_cmd.endswith("pre_tool_use_gate.cmd"))
            codex_toml = (root / ".codex" / "config.toml").read_text(encoding="utf-8")
            self.assertIn(r'"C:\\Tools\\venv\\Scripts\\python.exe"', codex_toml)


class TestLoopScanAlias(unittest.TestCase):
    """`incierge loop defect-scan` is the plain-English name of `mahoraga-scan`: same report, same exit code."""

    def _run(self, action, obs):
        from incierge.cli import main
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            rc = main(["loop", action, "--observations", str(obs), "--threshold", "2", "--python-only"])
        return rc, json.loads(buf.getvalue())

    def test_alias_matches_original_and_scan_is_not_vacuous(self):
        with tempfile.TemporaryDirectory() as td:
            obs = pathlib.Path(td) / "o.jsonl"
            row = json.dumps({"defect_class": "sandbox", "reason_code": "subshell_bypass", "write_files": ["src/s.py"]})
            obs.write_text(row + "\n" + row + "\n", encoding="utf-8")
            rc_a, a = self._run("defect-scan", obs)
            rc_b, b = self._run("mahoraga-scan", obs)
            self.assertEqual((rc_a, rc_b), (0, 0))
            self.assertEqual(a, b)
            self.assertEqual(a["promoted_count"], 1, "positive control: two equal defects are promoted")
            obs.write_text(row + "\n", encoding="utf-8")
            self.assertEqual(self._run("defect-scan", obs)[1]["promoted_count"], 0, "negative control: one is not")


class TestMcpDocConsistency(unittest.TestCase):
    """llms.txt and both MCP tutorials must agree with GUARD_TOOLS_SCHEMA."""

    @staticmethod
    def _check_doc(text: str, tool_names: list[str], require_table_count: bool) -> list[str]:
        n = len(tool_names)
        missing = [name for name in tool_names if f"`{name}`" not in text]
        errors = [f"missing {m}" for m in missing]
        if require_table_count and f"| `incierge-mcp` | {n} |" not in text:
            errors.append(f"expected table tool count {n}")
        return errors

    def test_tutorials_and_llms_match_guard_tools_schema(self) -> None:
        from incierge.guard.mcp_server import GUARD_TOOLS_SCHEMA

        repo_root = pathlib.Path(__file__).resolve().parent.parent
        tool_names = [t["name"] for t in GUARD_TOOLS_SCHEMA]
        self.assertGreaterEqual(len(tool_names), 12)

        for rel, has_table in [
            ("llms.txt", False),
            ("docs/mcp_tutorial.md", True),
            ("docs/ja/MCP_TUTORIAL.md", True),
        ]:
            txt = (repo_root / rel).read_text(encoding="utf-8")
            self.assertEqual(self._check_doc(txt, tool_names, has_table), [], f"drift in {rel}")

        # Negative control: dropping one tool or keeping stale "| 7 |" is caught.
        stale = "| Guard MCP | `incierge guard-mcp --repo <dir>` | `incierge-mcp` | 7 |\n" + "\n".join(
            f"`{name}`" for name in tool_names[:-1]
        )
        neg_errors = self._check_doc(stale, tool_names, True)
        self.assertEqual(len(neg_errors), 2)


if __name__ == "__main__":
    unittest.main()
