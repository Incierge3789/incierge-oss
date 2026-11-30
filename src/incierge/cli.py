#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""incierge.cli — command-line interface for incierge (Open-Core v0.2.0).

CLI of the incierge Python package (no runtime dependencies):
- `incierge init`: Scaffold a doctrine file (with `--full`: purpose file, conditions and observations ledgers)
- `incierge install-hooks`: Install hook scripts for Claude Code and Cursor (Cursor: beforeShellExecution and stop only) and Guard MCP config for Claude Code, Cursor, Codex and Antigravity
- `incierge router`: 6-runner capacity planner & cross-family reviewer selector
- `incierge review`: Cross-review admission check (3-round budget, timeout floor)
- `incierge loop`: desired-state loop (`diff`, `authorize`, `dispatch`, `mahoraga-scan`, `verify-class`)
- `incierge guard-mcp`: Run the 7-tool Guard MCP JSON-RPC 2.0 stdio server
- `incierge kernel`: Inspect or build optional native Rust `incierge-kernel`
- `incierge doctor`: Check doctrine file, decision-log hash chain, and sandbox positive/negative controls
- `incierge sandbox`: Evaluate commands against the five command classes of Blocking Conditions 1-5 (conditions 6-7 are separate scripts) / run sandbox MCP
- `incierge broker`: Git concurrency index.lock manager (`acquire` records the CLI's own PID and exits, so the lock is immediately reclaimable)
- `incierge gate`: Rule 5 empty judgment and pre-commit self-checker
- `incierge adapter`: Multi-model execution adapter formatting and provider inspection
"""
from __future__ import annotations

import argparse
import dataclasses
import json
import os
import pathlib
import shutil
import subprocess
import sys
from typing import List, Optional

from incierge import __version__
from incierge.adapter import Message, ModelRequest, get_adapter
from incierge.broker.lock import GitLockBroker, LockTimeoutError
from incierge.capacity.router import (
    CANONICAL_RUNNERS,
    default_six_runner_buckets,
    detect_local_terrain,
    select_fanin_reviewers,
    select_fanout_slice_pack,
)
from incierge.gate.selfcheck import check_precommit
from incierge.guard.mcp_server import run_guard_mcp_server, verify_decision_hash_chain
from incierge.harness.installer import install_client_hooks
from incierge.kernel.bridge import (
    build_rust_kernel,
    kernel_status,
    run_kernel_diff_compute,
    run_kernel_mahoraga_scan,
)
from incierge.loop.engine import (
    diff_compute,
    gate_authorize,
    mahoraga_verify_class,
    slice_dispatch,
)
from incierge.review.contract import (
    ReviewLaunchRecord,
    evaluate_review_admission,
)
from incierge.sandbox.interceptor import evaluate_command
from incierge.sandbox.mcp import run_mcp_server


DOCTRINE_TEMPLATE = """# INCIERGE OPERATING DOCTRINE (Autonomous Agent Specification)

1. Zero-Human Intervention Principle (ask_human=false):
   - Non-gate human interventions numerator = 0 (binary).
   - Autonomous completion of plans, tests, and repairs without pause.

2. 7 Blocking Conditions (Strict Human Authorization Required):
   - Scope deviation / unapproved major shifts
   - Destructive operations (rm -rf /, git reset --hard, DROP TABLE)
   - Direct production impact / production deploy
   - External information publishing / public disclosure
   - Billable actions
   - Secrets / Credentials / Recovery keys handling
   - Major unresolved specification branch

3. Layer-0 Corrigibility & Protected Files:
   - Modifying `policy/*`, `adr/*`, `ARCHITECTURE.md`, `OWNERSHIP.md`, `MANIFEST.yaml`, or `LICENSE`
     requires a prior hash-chained `critical_decision` (`phase=complete`) in `docs/decision_log.jsonl`.

4. Rule 5 Falsifiability & Empty Judgement Prohibition:
   - Evaluators must distinguish between 'unscannable/undetermined' and '0 hits'.
   - No tautological or non-falsifiable positive-only controls.
"""

PURPOSE_TEMPLATE = """# Project Purpose Canon

- Objective: Zero-human-intervention (`ask_human=false`) autonomous engineering with auditable evidence.
- Pass criterion: Non-gate human hand-back numerator == 0 (binary).
"""

def _initial_condition_line() -> str:
    probe = (
        "if exist .agents\\rules\\00-incierge-doctrine.md (exit 0) else (exit 1)"
        if os.name == "nt" and not shutil.which("sh")
        else "test -f .agents/rules/00-incierge-doctrine.md"
    )
    row = {
        "condition_id": "OC-BOOTSTRAP-001",
        "title": "Repository baseline doctrine exists",
        "side": "self",
        "risk": "Low",
        "probe_cmd": probe,
        "write_files": [".agents/rules/00-incierge-doctrine.md"],
        "engine_lane": "main",
    }
    return json.dumps(row, separators=(",", ":")) + "\n"


def cmd_init(args: argparse.Namespace) -> int:
    """Scaffold zero-human agent governance into the target directory."""
    target_dir = pathlib.Path(args.target).resolve()
    print(f"[incierge init] Scaffolding autonomous governance in: {target_dir}")

    agents_rules_dir = target_dir / ".agents" / "rules"
    agents_rules_dir.mkdir(parents=True, exist_ok=True)

    doctrine_file = agents_rules_dir / "00-incierge-doctrine.md"
    if not doctrine_file.exists() or args.force:
        doctrine_file.write_text(DOCTRINE_TEMPLATE, encoding="utf-8")
        print(f"  + Created {doctrine_file.relative_to(target_dir)}")
    else:
        print(f"  = Exists {doctrine_file.relative_to(target_dir)}")

    if getattr(args, "full", False):
        purpose_file = target_dir / "policy" / "purpose.md"
        purpose_file.parent.mkdir(parents=True, exist_ok=True)
        if not purpose_file.exists() or args.force:
            purpose_file.write_text(PURPOSE_TEMPLATE, encoding="utf-8")
            print(f"  + Created {purpose_file.relative_to(target_dir)}")

        cond_file = target_dir / "docs" / "outcome_contracts" / "conditions.jsonl"
        cond_file.parent.mkdir(parents=True, exist_ok=True)
        if not cond_file.exists() or args.force:
            cond_file.write_text(_initial_condition_line(), encoding="utf-8")
            print(f"  + Created {cond_file.relative_to(target_dir)}")

        obs_file = target_dir / "docs" / "observations.jsonl"
        if not obs_file.exists():
            obs_file.write_text("", encoding="utf-8")
            print(f"  + Created {obs_file.relative_to(target_dir)}")

    gitignore = target_dir / ".gitignore"
    git_entries = ["\n# incierge ephemeral\n", "*.tmp\n", ".venv/\n", ".incierge/\n"]
    if gitignore.exists():
        content = gitignore.read_text(encoding="utf-8")
        append_entries = [e for e in git_entries if e.strip() and e.strip() not in content]
        if append_entries:
            with gitignore.open("a", encoding="utf-8") as f:
                f.writelines(append_entries)
            print(f"  + Updated {gitignore.relative_to(target_dir)}")
    else:
        gitignore.write_text("".join(git_entries), encoding="utf-8")
        print(f"  + Created {gitignore.relative_to(target_dir)}")

    print("[incierge init] Success. Autonomous agent doctrine and safety baseline installed.")
    return 0


def cmd_install_hooks(args: argparse.Namespace) -> int:
    repo_root = pathlib.Path(args.repo).resolve()
    targets = [t.strip() for t in args.target.split(",") if t.strip()]
    res = install_client_hooks(repo_root, targets=targets, dry_run=args.dry_run)
    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0


def cmd_router(args: argparse.Namespace) -> int:
    terrain = detect_local_terrain(active_sessions=args.active_sessions)
    buckets = default_six_runner_buckets(local_models_served=args.include_local)
    if args.action == "status":
        out = {
            "terrain": terrain.to_dict(),
            "runners": list(CANONICAL_RUNNERS),
            "buckets": [dataclasses.asdict(b) for b in buckets],
        }
        print(json.dumps(out, indent=2, ensure_ascii=False))
        return 0

    units = [u.strip() for u in args.units.split(",") if u.strip()]
    fanout = select_fanout_slice_pack(units, terrain, buckets)
    fanin = select_fanin_reviewers(args.author_vendor, buckets, required_count=2)
    out = {
        "terrain": terrain.to_dict(),
        "fanout": [dataclasses.asdict(a) for a in fanout],
        "fanin_reviewers": fanin.reviewer_vendors(),
    }
    print(json.dumps(out, indent=2, ensure_ascii=False))
    return 0


def cmd_review(args: argparse.Namespace) -> int:
    records: List[ReviewLaunchRecord] = []
    if args.ledger and pathlib.Path(args.ledger).is_file():
        for ln in pathlib.Path(args.ledger).read_text(encoding="utf-8").splitlines():
            if ln.strip():
                d = json.loads(ln)
                records.append(
                    ReviewLaunchRecord(
                        subject_id=str(d["subject_id"]),
                        claim_tag=str(d["claim_tag"]),
                        vendor=str(d["vendor"]),
                        status=str(d.get("status") or "completed"),
                    )
                )
    dec = evaluate_review_admission(
        records=records,
        subject_id=args.subject,
        claim_tag=args.tag,
        vendor=args.vendor,
        requested_timeout_s=args.timeout,
        auto_floor_timeout=args.auto_floor,
    )
    print(json.dumps(dataclasses.asdict(dec), indent=2, ensure_ascii=False))
    return 0 if dec.allowed else 2


def cmd_loop(args: argparse.Namespace) -> int:
    repo_root = pathlib.Path(args.repo).resolve()
    if args.action == "diff":
        cpath = pathlib.Path(args.conditions) if args.conditions else None
        rep = run_kernel_diff_compute(repo_root, conditions_path=cpath, prefer_rust=not args.python_only)
        print(json.dumps(rep, indent=2, ensure_ascii=False))
        return 0

    if args.action == "authorize":
        wfiles = [x.strip() for x in (args.write_files or "").split(",") if x.strip()]
        tok = gate_authorize(repo_root, args.unit_key, args.stage, wfiles)
        print(json.dumps(dataclasses.asdict(tok), indent=2, ensure_ascii=False))
        return 0

    if args.action == "dispatch":
        cpath = pathlib.Path(args.conditions) if args.conditions else None
        drep = diff_compute(repo_root, conditions_path=cpath)
        terrain = detect_local_terrain()
        slots = args.slots if args.slots > 0 else terrain.remaining_physical_slots()
        plan = slice_dispatch(repo_root, drep.candidates, total_slots=slots)
        print(json.dumps(plan.to_dict(), indent=2, ensure_ascii=False))
        return 0

    if args.action == "mahoraga-scan":
        obs = pathlib.Path(args.observations) if args.observations else (repo_root / "docs" / "observations.jsonl")
        mrep = run_kernel_mahoraga_scan(
            obs, threshold=args.threshold, repo_root=repo_root, prefer_rust=not args.python_only
        )
        print(json.dumps(mrep, indent=2, ensure_ascii=False))
        return 0

    if args.action == "verify-class":
        if not args.class_key or not args.positive_cmd or not args.negative_cmd:
            print(
                "[loop: ERROR] verify-class requires --class-key, --positive-cmd and --negative-cmd "
                "(there are no default controls: a default pair would always pass)",
                file=sys.stderr,
            )
            return 2
        vrep = mahoraga_verify_class(
            repo_root=repo_root,
            class_key=args.class_key,
            positive_control_cmd=args.positive_cmd,
            negative_control_cmd=args.negative_cmd,
        )
        print(json.dumps(vrep.to_dict(), indent=2, ensure_ascii=False))
        return 0 if vrep.passed else 1

    return 0


def cmd_guard_mcp(args: argparse.Namespace) -> int:
    repo_root = pathlib.Path(args.repo).resolve()
    return run_guard_mcp_server(repo_root=repo_root)


def cmd_kernel(args: argparse.Namespace) -> int:
    repo_root = pathlib.Path(args.repo).resolve() if args.repo else None
    if args.action == "status":
        print(json.dumps(kernel_status(repo_root), indent=2, ensure_ascii=False))
        return 0
    res = build_rust_kernel(repo_root)
    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0 if res.get("built") or res.get("reason") == "cargo_not_installed_using_python_fallback" else 1


def cmd_doctor(args: argparse.Namespace) -> int:
    repo_root = pathlib.Path(args.repo).resolve()
    chain = verify_decision_hash_chain(repo_root / "docs" / "decision_log.jsonl")
    sbx_block = evaluate_command("git reset --hard HEAD~1")
    sbx_allow = evaluate_command("git status --short")
    kstat = kernel_status(repo_root)
    doctrine_ok = (repo_root / ".agents" / "rules" / "00-incierge-doctrine.md").is_file()

    checks = {
        "version": __version__,
        "repo_root": str(repo_root),
        "doctrine_present": doctrine_ok,
        "decision_hash_chain_valid": bool(chain["valid"]),
        "sandbox_positive_control_blocks": not sbx_block.allowed,
        "sandbox_negative_control_allows": sbx_allow.allowed,
        "kernel": kstat,
    }
    healthy = (
        checks["decision_hash_chain_valid"]
        and checks["sandbox_positive_control_blocks"]
        and checks["sandbox_negative_control_allows"]
    )
    checks["healthy"] = healthy
    print(json.dumps(checks, indent=2, ensure_ascii=False))
    return 0 if healthy else 1


def cmd_broker(args: argparse.Namespace) -> int:
    """Manage Git concurrency lock broker."""
    broker = GitLockBroker(
        repo_path=args.repo,
        lock_timeout=args.timeout,
        stale_threshold=args.stale,
        verbose=args.verbose,
    )

    if args.action == "status":
        st = broker.check_lock()
        print(json.dumps(st, indent=2, ensure_ascii=False))
        return 0

    if args.action == "break-stale":
        broken = broker.break_lock_if_stale()
        if broken:
            print("[broker] Stale lock successfully broken.")
        else:
            print("[broker] No stale lock detected.")
        return 0

    if args.action == "acquire":
        try:
            broker.acquire()
            print(f"[broker] Lock acquired successfully (PID {os.getpid()}).")
            return 0
        except LockTimeoutError as e:
            print(f"[broker: TIMEOUT] {e}", file=sys.stderr)
            return 1

    if args.action == "release":
        broker._owned = True
        if broker.release():
            print("[broker] Lock released.")
            return 0
        print("[broker] Lock release failed or not present.", file=sys.stderr)
        return 1

    return 0


def cmd_gate(args: argparse.Namespace) -> int:
    """Run Rule 5 empty judgment and tautology gate checks."""
    target_files = []
    if args.files:
        for f in args.files:
            target_files.append(pathlib.Path(f))
    else:
        cwd = pathlib.Path.cwd()
        for root, dirs, files in os.walk(cwd):
            dirs[:] = [
                d
                for d in dirs
                if not d.startswith(".") and d not in ("venv", "__pycache__", "build", "dist", "target")
            ]
            for f in files:
                if f.endswith(".py"):
                    target_files.append(pathlib.Path(root) / f)

    res = check_precommit(target_files)
    if args.json:
        print(json.dumps(res, indent=2, ensure_ascii=False))
    else:
        print(f"[gate] {res['summary']}")
        for v in res["violations"]:
            print(f"  VIOLATION: {v}", file=sys.stderr)
        for u in res["unmeasurable"]:
            print(f"  UNMEASURABLE: {u}", file=sys.stderr)

    return 0 if res["passed"] else 1


def cmd_adapter(args: argparse.Namespace) -> int:
    """Inspect and format requests across multi-model providers."""
    if args.action == "list":
        providers = ["anthropic", "openai", "gemini", "local"]
        print("[adapter] Supported model providers:")
        for p in providers:
            print(f"  - {p}")
        return 0

    if args.action == "format":
        try:
            adapter = get_adapter(args.provider_or_model)
        except ValueError as e:
            print(f"[adapter: ERROR] {e}", file=sys.stderr)
            return 1

        req = ModelRequest(
            model=args.provider_or_model,
            messages=[Message(role="user", content=args.prompt)],
            system_prompt=args.system,
        )
        formatted = adapter.format_request(req)
        print(json.dumps(formatted, indent=2, ensure_ascii=False))
        return 0

    return 0


def _ensure_utf8_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        enc = getattr(stream, "encoding", None)
        if isinstance(enc, str) and enc.lower().replace("-", "") != "utf8" and hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass


def main(argv: Optional[List[str]] = None) -> int:
    _ensure_utf8_stdio()
    if argv is None:
        argv = sys.argv[1:]

    if argv and argv[0] == "sandbox":
        if len(argv) > 1 and argv[1] == "mcp":
            run_mcp_server()
            return 0

        cmd_args = []
        sb_flags = []
        i = 2 if len(argv) > 1 and argv[1] == "run" else 1
        is_cmd = False
        while i < len(argv):
            arg = argv[i]
            if not is_cmd and arg in ("--json", "-j"):
                sb_flags.append(arg)
                i += 1
            elif not is_cmd and arg == "--cwd" and i + 1 < len(argv):
                sb_flags.extend([arg, argv[i + 1]])
                i += 2
            elif not is_cmd and arg == "--":
                is_cmd = True
                i += 1
            else:
                is_cmd = True
                cmd_args.append(arg)
                i += 1

        json_output = "--json" in sb_flags or "-j" in sb_flags
        cwd = None
        if "--cwd" in sb_flags:
            idx = sb_flags.index("--cwd")
            cwd = sb_flags[idx + 1]

        command_str = " ".join(cmd_args)
        decision = evaluate_command(command_str, cwd=cwd)
        if json_output:
            print(json.dumps(decision.to_dict(), indent=2, ensure_ascii=False))
        else:
            if decision.allowed:
                print(f"[sandbox: ALLOW] {decision.reason}")
            else:
                print(f"[sandbox: BLOCK] {decision.reason}", file=sys.stderr)
                if decision.violation_type:
                    print(f"  violation_type: {decision.violation_type}", file=sys.stderr)
        return 0 if decision.allowed else 2

    parser = argparse.ArgumentParser(
        prog="incierge",
        description="incierge — governance toolkit for autonomous coding agents",
        epilog=(
            "also: `incierge sandbox [run] [--json] [--cwd DIR] [--] <command...>` evaluates a command "
            "against the command classes of Blocking Conditions 1-5 (lexical match); `incierge sandbox mcp` runs the sandbox MCP server."
        ),
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    subparsers = parser.add_subparsers(dest="subcommand", required=True)

    # init
    p_init = subparsers.add_parser("init", help="Scaffold the doctrine file (and, with --full, purpose and ledgers) in a repo")
    p_init.add_argument("target", nargs="?", default=".", help="Target directory")
    p_init.add_argument("-f", "--force", action="store_true", help="Overwrite existing files")
    p_init.add_argument("--full", action="store_true", help="Also scaffold policy/purpose.md & desired-state ledgers")
    p_init.set_defaults(func=cmd_init)

    # install-hooks
    p_hooks = subparsers.add_parser("install-hooks", help="Install hook scripts (Claude Code, Cursor) & Guard MCP config (Claude Code, Cursor, Codex, Antigravity)")
    p_hooks.add_argument("--repo", default=".", help="Target repository directory")
    p_hooks.add_argument("--target", default="all", help="Comma-separated: claude,cursor,codex,antigravity,all")
    p_hooks.add_argument("--dry-run", action="store_true", help="Report planned files without writing")
    p_hooks.set_defaults(func=cmd_install_hooks)

    # router
    p_rt = subparsers.add_parser("router", help="6-runner capacity planner (prints a plan, launches nothing)")
    p_rt.add_argument("action", choices=["status", "plan"])
    p_rt.add_argument("--units", default="U-1,U-2,U-3", help="Comma-separated slice unit keys")
    p_rt.add_argument("--author-vendor", default="claude", help="Primary author vendor for Fan-In review")
    p_rt.add_argument("--active-sessions", type=int, default=0, help="Currently active sessions")
    p_rt.add_argument("--include-local", action="store_true", help="Include local muse/gemma buckets")
    p_rt.set_defaults(func=cmd_router)

    # review
    p_rev = subparsers.add_parser("review", help="Cross-review admission check (exit 2 when refused)")
    p_rev.add_argument("--subject", required=True, help="Review subject identifier")
    p_rev.add_argument("--tag", required=True, help="Claim tag (e.g. review-r1, plan_review-r1)")
    p_rev.add_argument("--vendor", required=True, help="Reviewer vendor name")
    p_rev.add_argument("--timeout", type=int, default=None, help="Requested timeout (s)")
    p_rev.add_argument("--auto-floor", action="store_true", help="Raise short timeouts to contract minimum")
    p_rev.add_argument("--ledger", default=None, help="Optional JSONL file of prior ReviewLaunchRecord entries")
    p_rev.set_defaults(func=cmd_review)

    # loop
    p_loop = subparsers.add_parser("loop", help="Desired-state loop & Mahoraga defect scan")
    p_loop.add_argument("action", choices=["diff", "authorize", "dispatch", "mahoraga-scan", "verify-class"])
    p_loop.add_argument("--repo", default=".", help="Repository root")
    p_loop.add_argument("--conditions", default=None, help="Path to conditions.jsonl")
    p_loop.add_argument("--observations", default=None, help="Path to observations.jsonl")
    p_loop.add_argument("--threshold", type=int, default=2, help="Mahoraga promotion threshold")
    p_loop.add_argument("--unit-key", default="OC-1", help="Unit key for authorize")
    p_loop.add_argument("--stage", default="build", choices=["scout", "build"], help="Slice dispatch stage")
    p_loop.add_argument("--write-files", default="", help="Comma-separated write_files for authorize")
    p_loop.add_argument("--slots", type=int, default=0, help="Override slot budget for dispatch")
    p_loop.add_argument("--class-key", default="", help="Defect class key for verify-class (required for it)")
    p_loop.add_argument("--positive-cmd", default=None, help="verify-class: command that must fail when the defect is injected (required)")
    p_loop.add_argument("--negative-cmd", default=None, help="verify-class: command that must pass on clean state (required)")
    p_loop.add_argument("--python-only", action="store_true", help="Force Python stdlib engine even if Rust binary exists")
    p_loop.set_defaults(func=cmd_loop)

    # guard-mcp
    p_gmcp = subparsers.add_parser("guard-mcp", help="Run the 7-tool Guard MCP JSON-RPC 2.0 server over stdio")
    p_gmcp.add_argument("--repo", default=".", help="Repository root to govern")
    p_gmcp.set_defaults(func=cmd_guard_mcp)

    # kernel
    p_krn = subparsers.add_parser("kernel", help="Inspect or compile optional native Rust incierge-kernel")
    p_krn.add_argument("action", choices=["status", "build"])
    p_krn.add_argument("--repo", default=None, help="incierge-oss repository root containing crates/")
    p_krn.set_defaults(func=cmd_kernel)

    # doctor
    p_doc = subparsers.add_parser("doctor", help="Check doctrine file, decision-log chain and sandbox controls")
    p_doc.add_argument("--repo", default=".", help="Repository root")
    p_doc.set_defaults(func=cmd_doctor)

    # broker
    p_brk = subparsers.add_parser("broker", help="Git concurrency index.lock manager (acquire: the CLI records its own PID and exits)")
    p_brk.add_argument("action", choices=["status", "break-stale", "acquire", "release"])
    p_brk.add_argument("--repo", default=".", help="Git repo path")
    p_brk.add_argument("--timeout", type=float, default=10.0, help="Lock acquire timeout (s)")
    p_brk.add_argument("--stale", type=float, default=30.0, help="Stale lock threshold (s)")
    p_brk.add_argument("-v", "--verbose", action="store_true", help="Verbose log output")
    p_brk.set_defaults(func=cmd_broker)

    # gate
    p_gate = subparsers.add_parser("gate", help="Run Rule 5 pre-commit checks")
    p_gate.add_argument("files", nargs="*", help="Python files to check")
    p_gate.add_argument("--json", action="store_true", help="Output JSON summary")
    p_gate.set_defaults(func=cmd_gate)

    # adapter
    p_adp = subparsers.add_parser("adapter", help="Multi-model execution adapter commands")
    p_adp.add_argument("action", choices=["list", "format"])
    p_adp.add_argument("--provider-or-model", "-m", default="claude", help="Provider or model name")
    p_adp.add_argument("--prompt", "-p", default="Hello, world!", help="Prompt text")
    p_adp.add_argument("--system", "-s", default=None, help="System prompt")
    p_adp.set_defaults(func=cmd_adapter)

    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except (OSError, ValueError, PermissionError, RuntimeError, subprocess.TimeoutExpired) as exc:
        print(f"[incierge {args.subcommand}: ERROR] {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
