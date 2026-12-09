#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""incierge.cli — command-line interface for incierge (v0.5.0).

CLI of the incierge Python package (no runtime dependencies):
- `incierge init`: Scaffold a doctrine file (with `--full`: purpose file, conditions and observations ledgers)
- `incierge install-hooks`: Install hook scripts for Claude Code and Cursor (Cursor: beforeShellExecution and stop only) and Guard MCP config for Claude Code, Cursor, Codex and Antigravity
- `incierge router`: 6-runner capacity planner & cross-family reviewer selector
- `incierge review`: Cross-review admission check (3-round budget, timeout floor)
- `incierge loop`: desired-state loop (`diff`, `authorize`, `dispatch`, `mahoraga-scan` / `defect-scan`, `verify-class`)
- `incierge guard-mcp`: Run the 12-tool Guard MCP JSON-RPC 2.0 stdio server
- `incierge kernel`: Inspect or build optional native Rust `incierge-kernel`
- `incierge doctor`: Check doctrine file, decision-log hash chain, and sandbox positive/negative controls
- `incierge sandbox`: Evaluate commands against the five command classes of Blocking Conditions 1-5 (conditions 6-7 are separate scripts) / run sandbox MCP
- `incierge broker`: Git concurrency index.lock manager (`acquire` records the CLI's own PID and exits, so the lock is immediately reclaimable)
- `incierge gate`: Rule 5 empty judgment and pre-commit self-checker
- `incierge adapter`: Multi-model execution adapter formatting and provider inspection
- `incierge license verify`: Optional offline Ed25519 signature-verification primitive for a signed token (`INCIERGE_LICENSE_KEY` or `--token-file`)
- `incierge quarantine check`: Apply a patch in a throw-away worktree and run your checks there (model-free; `--oracles` adds the deterministic before/after oracle stage)
- `incierge rollback`: One-shot, model-free rollback reflex to a known-good commit (`rollback watch` runs it continuously)
- `incierge slice run`: Direct slice executor for one signed dispatch token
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

    if args.action in ("mahoraga-scan", "defect-scan"):      # "mahoraga-scan" is the original name, kept as an alias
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
    # 0 pass / 1 a violation was found / 2 nothing could be measured (unmeasurable is never read as a pass)
    rc = 0 if res["passed"] else (1 if res["violations"] else 2)
    if args.prescription:
        from incierge.prescription import from_gate

        print(json.dumps(from_gate(res, args), separators=(",", ":")))
        return rc
    if args.json:
        print(json.dumps(res, indent=2, ensure_ascii=False))
    else:
        print(f"[gate] {res['summary']}")
        for v in res["violations"]:
            print(f"  VIOLATION: {v}", file=sys.stderr)
        for u in res["unmeasurable"]:
            print(f"  UNMEASURABLE: {u}", file=sys.stderr)

    return rc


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


def cmd_license(args: argparse.Namespace) -> int:
    """`license verify`: rc 0 valid, 1 invalid (the reason is printed), 2 token file unreadable."""
    from incierge import licensing

    token = None
    if args.token_file:
        try:
            with open(args.token_file, "r", encoding="utf-8") as fh:
                token = fh.read()
        except (OSError, UnicodeDecodeError) as exc:
            out = {"valid": False, "reason": "token_file_unreadable", "detail": type(exc).__name__}
            sys.stderr.write(f"license: token file unreadable ({type(exc).__name__})\n")
            print(json.dumps(out, ensure_ascii=False) if args.json else "invalid: token_file_unreadable")
            return 2
    res = licensing.verify_license(token)
    if args.json:
        print(json.dumps(res.as_dict(), ensure_ascii=False))
    elif res.valid:
        c = res.claims or {}
        print(f"valid: tier={c.get('tier')} seats={c.get('seats')} exp={c.get('exp')} key_id={c.get('key_id')}")
    else:
        print(f"invalid: {res.reason}" + (f" ({res.detail})" if res.detail else ""))
    return 0 if res.valid else 1


def cmd_wag(args: argparse.Namespace) -> int:
    """`wag keygen|jwks|issue|verify`: rc 0 pass, 1 an assertion was rejected, 2 unmeasurable (keyring / token unreadable)."""
    from incierge import wag

    return wag.run_cli(args)


def cmd_spec(args: argparse.Namespace) -> int:
    """`spec decompose|coverage`: rc 0 pass, 1 an item has no evidence, 2 unmeasurable (unreadable or empty input, 0 items)."""
    from incierge import spec_decomposer

    return spec_decomposer.run_cli(args)


def cmd_spine(args: argparse.Namespace) -> int:
    """`spine append|verify|project`: rc 0 pass, 1 the chain is tampered (or an assertion was rejected), 2 unmeasurable."""
    from incierge import spine

    return spine.run_cli(args)


def cmd_workspace_gc(args: argparse.Namespace) -> int:
    """`workspace-gc plan|run`: rc 0 nothing to do / reclaimed, 1 something not reclaimed, 2 unmeasurable."""
    from incierge import workspace_gc

    return workspace_gc.run_cli(args)


def cmd_blind_check(args: argparse.Namespace) -> int:
    """`blind-check keygen|pack|sign|verify`: rc 0 pass, 1 fail (tampered / mismatched / verdict fail), 2 unmeasurable."""
    from incierge import blind_check

    return blind_check.run_cli(args)


def cmd_falsify(args: argparse.Namespace) -> int:
    """`falsify static|mutate`: rc 0 falsifiable, 1 a non-falsifiable check / surviving mutant, 2 unmeasurable."""
    from incierge import falsify

    return falsify.run_cli(args)


def _print_doc(doc: dict, as_json: bool) -> None:
    if as_json:
        print(json.dumps(doc, ensure_ascii=False, default=str))
        return
    print(f"{doc.get('state', doc.get('result'))}: {doc.get('why') or 'ok'}")
    for item in doc.get("items", []) or []:
        print(f"  {item.get('kind')}:{item.get('id')} -> {item.get('result')}" + (f" ({item['why']})" if item.get("why") else ""))


def cmd_quarantine(args: argparse.Namespace) -> int:
    """`quarantine check`: rc 0 pass / 1 fail / 2 unmeasurable. `--oracles` adds the deterministic oracle stage."""
    from incierge.quarantine import quarantine_check

    stage = None
    if args.oracles:
        from incierge.oracles import oracle_stage as stage  # noqa: F811
    doc = quarantine_check(args.repo, patch=args.patch, rng=args.range, sha=args.sha, checks=args.check or [], stage=stage,
                           isolation=args.isolation)
    if args.prescription:
        from incierge.prescription import from_quarantine

        print(json.dumps(from_quarantine(doc, args), separators=(",", ":")))
        return int(doc["rc"])
    _print_doc(doc, args.json)
    return int(doc["rc"])


def cmd_rollback(args: argparse.Namespace) -> int:
    """`rollback`: rc 0 healthy / 1 failed or would roll back / 2 unmeasurable / 3 rolled back and recovered.
    `rollback watch` runs the reflex continuously."""
    from incierge.rollback import rollback

    if args.action == "watch":
        from incierge.rollback_watch import watch

        try:
            return watch(args.repo, probe=args.probe, interval=args.interval, known_good=args.known_good,
                         max_cycles=args.max_cycles, dry_run=args.dry_run)
        except KeyboardInterrupt:
            return 0
    if not args.known_good:
        print("incierge rollback: --known-good REF is required", file=sys.stderr)
        return 2
    doc = rollback(args.repo, known_good=args.known_good, probe=args.probe, dry_run=args.dry_run)
    if args.prescription:
        from incierge.prescription import from_rollback

        print(json.dumps(from_rollback(doc, args), separators=(",", ":")))
        return int(doc["rc"])
    _print_doc(doc, args.json)
    return int(doc["rc"])


def cmd_slice(args: argparse.Namespace) -> int:
    from incierge.loop.slice_worker import main as slice_main

    argv = ["--repo", args.repo, "--token-file", args.token_file, "--runner", args.runner, "--base", args.base]
    if args.fallback_runners:
        argv += ["--fallback-runners", args.fallback_runners]
    if args.prompt_file:
        argv += ["--prompt-file", args.prompt_file]
    if args.verify:
        argv += ["--verify", args.verify]
    if args.land:
        argv.append("--land")
    if args.json:
        argv.append("--json")
    return slice_main(argv)


def _print_schema(rest: List[str]) -> int:
    """`incierge --schema [SUBCOMMAND]`: rc 0 with the JSON Schema document on stdout; rc 2 for an unknown subcommand."""
    from incierge.schema import build_schema

    doc = build_schema(build_parser())
    if len(rest) > 1:
        print("incierge --schema: at most one subcommand name", file=sys.stderr)
        return 2
    if rest:
        sub = doc["x-subcommands"].get(rest[0])
        if sub is None:
            print("incierge --schema: unknown subcommand %r (one of: %s)" % (rest[0], ", ".join(sorted(doc["x-subcommands"]))), file=sys.stderr)
            return 2
        doc = {"$schema": doc["$schema"], "$id": doc["$id"] + "#" + rest[0], "title": "incierge " + rest[0], "x-exit-codes": doc["x-exit-codes"],
               "x-subcommand": sub, "$defs": doc["$defs"]}
    print(json.dumps(doc, indent=2, ensure_ascii=False, sort_keys=False))
    return 0


def _ensure_utf8_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        enc = getattr(stream, "encoding", None)
        if isinstance(enc, str) and enc.lower().replace("-", "") != "utf8" and hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass


def build_parser() -> argparse.ArgumentParser:
    """The one parser definition. `--schema` is generated from it, so the two cannot drift."""
    parser = argparse.ArgumentParser(
        prog="incierge",
        description="incierge — OS / runtime security toolkit (worktree isolation, patch quarantine, model-free rollback, offline verification)",
        epilog=(
            "also: `incierge sandbox [run] [--json] [--cwd DIR] [--] <command...>` evaluates a command "
            "against the command classes of Blocking Conditions 1-5 (lexical match); `incierge sandbox mcp` runs the sandbox MCP server."
        ),
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("--schema", action="store_true",
                        help="Print one JSON Schema (draft 2020-12) for every subcommand's input and output plus the exit-code contract, then exit "
                             "(`incierge --schema [SUBCOMMAND]`; takes no other argument)")
    subparsers = parser.add_subparsers(dest="subcommand", required=True)

    # sandbox (handled before argparse in main(); declared here so --help and --schema describe it)
    p_sbx = subparsers.add_parser("sandbox", help="Evaluate a command against Blocking Conditions 1-5 (`sandbox run -- CMD`; `sandbox mcp` runs the sandbox MCP server)")
    p_sbx.add_argument("command", nargs="*", help="`run` or `mcp`, then the command to evaluate (use `--` before a command that starts with a dash)")
    p_sbx.add_argument("--json", "-j", action="store_true", help="Output JSON")
    p_sbx.add_argument("--cwd", default=None, help="Working directory the command is evaluated in")
    p_sbx.set_defaults(func=None)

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
    p_loop = subparsers.add_parser("loop", help="Desired-state loop & recurring-defect scan")
    p_loop.add_argument("action", choices=["diff", "authorize", "dispatch", "mahoraga-scan", "defect-scan", "verify-class"])
    p_loop.add_argument("--repo", default=".", help="Repository root")
    p_loop.add_argument("--conditions", default=None, help="Path to conditions.jsonl")
    p_loop.add_argument("--observations", default=None, help="Path to observations.jsonl")
    p_loop.add_argument("--threshold", type=int, default=2, help="recurring-defect promotion threshold")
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
    p_gmcp = subparsers.add_parser("guard-mcp", help="Run the 12-tool Guard MCP JSON-RPC 2.0 server over stdio")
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
    p_gate.add_argument("--prescription", action="store_true", help="Print only the compact prescription JSON (<=300 tokens; see --schema)")
    p_gate.set_defaults(func=cmd_gate)

    # adapter
    p_adp = subparsers.add_parser("adapter", help="Multi-model execution adapter commands")
    p_adp.add_argument("action", choices=["list", "format"])
    p_adp.add_argument("--provider-or-model", "-m", default="claude", help="Provider or model name")
    p_adp.add_argument("--prompt", "-p", default="Hello, world!", help="Prompt text")
    p_adp.add_argument("--system", "-s", default=None, help="System prompt")
    p_adp.set_defaults(func=cmd_adapter)

    # license
    p_lic = subparsers.add_parser("license", help="Offline Ed25519 signed-token verification (no network)")
    p_lic.add_argument("action", choices=["verify"])
    p_lic.add_argument("--token-file", default=None, help="Read the token from this file instead of INCIERGE_LICENSE_KEY")
    p_lic.add_argument("--json", action="store_true", help="Output JSON")
    p_lic.set_defaults(func=cmd_license)

    # wag
    p_wag = subparsers.add_parser("wag", help="Offline workload authorization grant (RFC 7523 JWT, EdDSA / ES256, local JWKS): issue and verify")
    p_wag.add_argument("action", choices=["keygen", "jwks", "issue", "verify"])
    p_wag.add_argument("--alg", choices=["EdDSA", "ES256"], default="EdDSA", help="Signing algorithm (keygen / jwks / issue)")
    p_wag.add_argument("--key-file", default=None, help="File with 64 hex characters of key material (keygen creates it, mode 0600)")
    p_wag.add_argument("--iss", default=None, help="issue: the issuer claim")
    p_wag.add_argument("--sub", default=None, help="issue: the workload identifier claim")
    p_wag.add_argument("--aud", action="append", default=None, help="issue: audience claim (repeatable); verify: the audience this verifier is")
    p_wag.add_argument("--ttl", type=int, default=300, help="issue: lifetime in seconds, 1..3600")
    p_wag.add_argument("--jti", default=None, help="issue: unique id (default: random)")
    p_wag.add_argument("--form", action="store_true", help="issue: print the RFC 7523 token request body instead of the bare JWT")
    p_wag.add_argument("--token-file", default=None, help="verify: file holding the assertion")
    p_wag.add_argument("--jwks", default=None, help="verify: local RFC 7517 jwks.json holding the trusted public keys")
    p_wag.add_argument("--trusted-iss", action="append", default=None, help="verify: an issuer to trust (repeatable, at least one)")
    p_wag.set_defaults(func=cmd_wag)

    # spec
    p_spec = subparsers.add_parser("spec", help="Spec decomposer: stable item list of a Markdown spec; Full-Item Coverage Check against evidence")
    p_spec.add_argument("action", choices=["decompose", "coverage"])
    p_spec.add_argument("--file", default=None, help="decompose: the Markdown spec (- for stdin)")
    p_spec.add_argument("--spec", default=None, help="coverage: the Markdown spec (- for stdin)")
    p_spec.add_argument("--evidence", nargs="+", default=None, help="coverage: evidence files (a test file, a receipt JSON listing item ids, a diff)")
    p_spec.add_argument("--json", action="store_true", help="Print the JSON document (decompose always does)")
    p_spec.add_argument("--prescription", action="store_true", help="Print only the compact prescription JSON (<=300 tokens; see --schema)")
    p_spec.set_defaults(func=cmd_spec)

    # spine
    p_sp = subparsers.add_parser("spine", help="Scoped State Spine: a hash-chained record of rejected hypotheses, verified conditions and failure patterns, projected per changed path")
    p_sp.add_argument("action", choices=["append", "verify", "project"])
    p_sp.add_argument("--repo", default=".", help="Repository root (default: .); the default spine file is REPO/.incierge/spine.jsonl")
    p_sp.add_argument("--file", default=None, help="The spine file (default: .incierge/spine.jsonl under --repo)")
    p_sp.add_argument("--kind", choices=["rejected", "verified", "failure"], default=None, help="append: the kind of fact")
    p_sp.add_argument("--text", default=None, help="append: the fact, one line (why it was rejected / what was verified / the failure pattern)")
    p_sp.add_argument("--paths", default=None, help="append: repo-relative paths of the fact; project: the changed paths (comma-separated)")
    p_sp.add_argument("--cmd", default=None, help="append (verified): the check command that was run")
    p_sp.add_argument("--rc", type=int, default=None, help="append (verified): the rc of that command, 0..255")
    p_sp.add_argument("--signature", default=None, help="append (failure): the failure signature")
    p_sp.add_argument("--ts", default=None, help="append: timestamp to record (default: now, UTC)")
    p_sp.add_argument("--token-file", default=None, help="append: file holding a workload assertion; its iss / sub / kid are recorded after local verification")
    p_sp.add_argument("--jwks", default=None, help="append: local RFC 7517 jwks.json for the assertion")
    p_sp.add_argument("--aud", default=None, help="append: the audience this verifier is, for the assertion")
    p_sp.add_argument("--trusted-iss", action="append", default=None, help="append: an issuer to trust for the assertion (repeatable)")
    p_sp.add_argument("--budget", type=int, default=300, help="project: token budget, ceil(len(compact JSON) / 3) (default 300)")
    p_sp.add_argument("--expect-head", default=None, help="verify: the head hash the chain must end at (detects a cut-off tail)")
    p_sp.add_argument("--json", action="store_true", help="Print the result document as JSON")
    p_sp.add_argument("--prescription", action="store_true", help="Print only the compact prescription JSON (<=300 tokens; see --schema)")
    p_sp.set_defaults(func=cmd_spine)

    # workspace-gc
    p_gc = subparsers.add_parser("workspace-gc", help="Workspace GC: reclaim finished worktrees, orphan locks and temporary build areas (never a live holder's)")
    p_gc.add_argument("action", choices=["plan", "run"], help="plan lists what would be removed (never deletes); run removes it, largest first")
    p_gc.add_argument("--repo", default=None, help="Git repository whose linked worktrees are candidates")
    p_gc.add_argument("--tmp-root", action="append", default=None, help="Scratch directory to scan for pytest / cargo / *.tmp areas and lock files (repeatable)")
    p_gc.add_argument("--min-age", default="6h", help="Minimum age of anything removed, like 6h / 30m / 2d (a bare number is hours)")
    p_gc.add_argument("--if-needed", action="store_true", help="Act only when free space is under the waterline or has dropped by more than the drop threshold since the last run's sample")
    p_gc.add_argument("--min-free-gb", type=float, default=10.0, help="Waterline in GiB of free space")
    p_gc.add_argument("--min-free-pct", type=float, default=None, help="Waterline as a percentage of the filesystem")
    p_gc.add_argument("--drop-gb", type=float, default=5.0, help="Free-space drop in GiB since the last sample that counts as needed")
    p_gc.add_argument("--state", default=None, help="State file holding the last free-space sample (default: first --tmp-root, else the repository's git dir)")
    p_gc.add_argument("--json", action="store_true", help="Output JSON")
    p_gc.add_argument("--prescription", action="store_true", help="Print only the compact prescription JSON (<=300 tokens; see --schema)")
    p_gc.set_defaults(func=cmd_workspace_gc)

    # blind-check
    p_bc = subparsers.add_parser("blind-check", help="Blind Diff Check: pack a diff + acceptance items + probe results, sign a hybrid receipt, verify it offline")
    p_bc.add_argument("action", choices=["keygen", "pack", "sign", "verify"])
    p_bc.add_argument("--repo", default=".", help="pack: the git repository")
    p_bc.add_argument("--base", default=None, help="pack: base revision of git diff base..head")
    p_bc.add_argument("--head", default=None, help="pack: head revision of git diff base..head")
    p_bc.add_argument("--items", default=None, help="pack: JSON list of acceptance items [{id, kind, text}]")
    p_bc.add_argument("--probe-results", default=None, help="pack: JSON list of probe results [{id | command, rc}]")
    p_bc.add_argument("--out", default=None, help="pack: the packet file to create; sign: the receipt file to create (never overwritten)")
    p_bc.add_argument("--packet", default=None, help="sign / verify: the packet file")
    p_bc.add_argument("--receipt", default=None, help="verify: the receipt file")
    p_bc.add_argument("--hybrid-key", default=None, help="keygen: private key file to create (mode 0600); sign: the private key file")
    p_bc.add_argument("--hybrid-pub", default=None, help="keygen: public key file to create; verify: the public key file")
    p_bc.add_argument("--hybrid-alg", choices=["ml-dsa-44+ed25519", "ml-dsa-65+ed25519", "ml-dsa-87+ed25519"], default="ml-dsa-65+ed25519", help="keygen: the composite algorithm")
    p_bc.add_argument("--wag-token", default=None, help="sign: file holding a workload assertion (needs --jwks and --trusted-iss)")
    p_bc.add_argument("--wag-key", default=None, help="sign: alternatively a wag key file; the assertion is issued locally (needs --iss and --sub)")
    p_bc.add_argument("--wag-alg", choices=["EdDSA", "ES256"], default="EdDSA", help="sign: algorithm of --wag-key")
    p_bc.add_argument("--iss", default=None, help="sign: issuer claim for --wag-key")
    p_bc.add_argument("--sub", default=None, help="sign: workload identifier claim for --wag-key")
    p_bc.add_argument("--aud", default=None, help="sign: assertion audience (default incierge-blind-check)")
    p_bc.add_argument("--jwks", default=None, help="sign / verify: local RFC 7517 jwks.json of the trusted issuer keys")
    p_bc.add_argument("--trusted-iss", action="append", default=None, help="sign / verify: a trusted issuer (repeatable)")
    p_bc.add_argument("--json", action="store_true", help="Print the result as one JSON document (see --schema)")
    p_bc.add_argument("--prescription", action="store_true", help="Print only the compact prescription JSON (<=300 tokens; see --schema)")
    p_bc.set_defaults(func=cmd_blind_check)

    # falsify
    p_fa = subparsers.add_parser("falsify", help="Falsification Probe: find checks that cannot fail (static) and mutants no test notices (mutate)")
    p_fa.add_argument("action", choices=["static", "mutate"])
    p_fa.add_argument("--path", default=None, help="static: a Python test / checker file or a directory of them")
    p_fa.add_argument("--target", default=None, help="mutate: the Python file whose decision points are mutated")
    p_fa.add_argument("--test", default=None, help="mutate: the test command (exit 0 = pass), run in an isolated copy; no shell")
    p_fa.add_argument("--max-mutants", type=int, default=20, help="mutate: at most this many mutants (1..500)")
    p_fa.add_argument("--seed", type=int, default=0, help="mutate: seed of the deterministic mutant selection")
    p_fa.add_argument("--timeout", type=float, default=120.0, help="mutate: seconds allowed per test run")
    p_fa.add_argument("--json", action="store_true", help="Output JSON")
    p_fa.add_argument("--prescription", action="store_true", help="Print only the compact prescription JSON (<=300 tokens; see --schema)")
    p_fa.set_defaults(func=cmd_falsify)

    # quarantine
    p_qr = subparsers.add_parser("quarantine", help="Apply a patch in a throw-away worktree and run checks there (model-free)")
    p_qr.add_argument("action", choices=["check"])
    p_qr.add_argument("--repo", default=".", help="Git repository")
    p_qr_src = p_qr.add_mutually_exclusive_group(required=True)
    p_qr_src.add_argument("--sha", default=None, help="Quarantine this commit (its diff against its parent)")
    p_qr_src.add_argument("--range", default=None, help="Quarantine the diff A..B")
    p_qr_src.add_argument("--patch", default=None, help="Quarantine this patch file (applied on HEAD)")
    p_qr.add_argument("--check", action="append", default=None, help="A check command run in the patched tree (repeatable); exit 0 = pass")
    p_qr.add_argument("--isolation", choices=["auto", "require", "off"], default=None,
                      help="OS isolation of the checks: auto (default, strongest probed), require (refuse unless isolated), off (env scrub only)")
    p_qr.add_argument("--oracles", action="store_true", help="Also run the declared deterministic oracles before vs after")
    p_qr.add_argument("--json", action="store_true", help="Output JSON")
    p_qr.add_argument("--prescription", action="store_true", help="Print only the compact prescription JSON (<=300 tokens; see --schema)")
    p_qr.set_defaults(func=cmd_quarantine)

    # rollback
    p_rb = subparsers.add_parser("rollback", help="Model-free rollback reflex: probe, and on failure return to a known-good commit")
    p_rb.add_argument("action", nargs="?", choices=["watch"], default=None, help="watch: continuous reflex")
    p_rb.add_argument("--repo", default=".", help="Git repository")
    p_rb.add_argument("--known-good", default=None, help="The commit / ref to return to when the probe fails")
    p_rb.add_argument("--probe", required=True, help="Health probe command, run in the working tree; exit 0 = healthy")
    p_rb.add_argument("--dry-run", action="store_true", help="Run the probe and report; change nothing")
    p_rb.add_argument("--interval", type=float, default=60.0, help="watch: seconds between cycles")
    p_rb.add_argument("--max-cycles", type=int, default=None, help="watch: stop after this many cycles")
    p_rb.add_argument("--json", action="store_true", help="Output JSON")
    p_rb.add_argument("--prescription", action="store_true", help="Print only the compact prescription JSON (<=300 tokens; see --schema)")
    p_rb.set_defaults(func=cmd_rollback)

    # slice
    p_sl = subparsers.add_parser("slice", help="Direct slice executor: carry out one signed dispatch token in an isolated worktree")
    p_sl.add_argument("action", choices=["run"])
    p_sl.add_argument("--repo", default=".", help="Git repository")
    p_sl.add_argument("--token-file", required=True, help="Slice dispatch token (JSON)")
    p_sl.add_argument("--runner", default="claude", choices=["claude", "codex", "cursor", "agy", "muse", "gemma"])
    p_sl.add_argument("--fallback-runners", default="", help="Comma-separated runners tried after --runner")
    p_sl.add_argument("--prompt-file", default="")
    p_sl.add_argument("--verify", default="", help="Verify command run in the worktree")
    p_sl.add_argument("--base", default="HEAD")
    p_sl.add_argument("--land", action="store_true", help="Fast-forward the current branch when verified")
    p_sl.add_argument("--json", action="store_true", help="Output JSON")
    p_sl.set_defaults(func=cmd_slice)
    return parser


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

    if argv and argv[0] == "--schema":
        return _print_schema(argv[1:])
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except (OSError, ValueError, PermissionError, RuntimeError, subprocess.TimeoutExpired) as exc:
        print(f"[incierge {args.subcommand}: ERROR] {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
