#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""incierge.cli — Universal Command-Line Interface for incierge.

Zero-dependency CLI providing:
- `incierge init`: Scaffold autonomous zero-human governance into any repo
- `incierge sandbox`: Evaluate commands against 7 Blocking conditions / run MCP server
- `incierge broker`: Git concurrency index.lock manager
- `incierge gate`: Rule 5 empty judgment and pre-commit self-checker
- `incierge adapter`: Model execution adapter formatting and provider inspection
"""
from __future__ import annotations

import argparse
import json
import os
import pathlib
import sys
from typing import List, Optional

from incierge import __version__
from incierge.adapter import Message, ModelRequest, get_adapter
from incierge.broker.lock import GitLockBroker, LockTimeoutError
from incierge.gate.selfcheck import check_precommit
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

3. Rule 5 Falsifiability & Empty Judgement Prohibition:
   - Evaluators must distinguish between 'unscannable/undetermined' and '0 hits'.
   - No tautological or non-falsifiable positive-only controls.
"""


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

    gitignore = target_dir / ".gitignore"
    git_entries = ["\n# incierge ephemeral\n", "*.tmp\n", ".venv/\n"]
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

    elif args.action == "break-stale":
        broken = broker.break_lock_if_stale()
        if broken:
            print("[broker] Stale lock successfully broken.")
            return 0
        else:
            print("[broker] No stale lock detected.")
            return 0

    elif args.action == "acquire":
        try:
            broker.acquire()
            print(f"[broker] Lock acquired successfully (PID {os.getpid()}).")
            return 0
        except LockTimeoutError as e:
            print(f"[broker: TIMEOUT] {e}", file=sys.stderr)
            return 1

    elif args.action == "release":
        broker._owned = True  # force release attempt if requested via cli
        if broker.release():
            print("[broker] Lock released.")
            return 0
        else:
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
            dirs[:] = [d for d in dirs if not d.startswith(".") and d not in ("venv", "__pycache__", "build", "dist")]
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
        providers = ["anthropic", "openai", "gemini"]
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


def main(argv: Optional[List[str]] = None) -> int:
    if argv is None:
        argv = sys.argv[1:]

    # Special handling for `sandbox` to avoid option parsing collisions (e.g. `sandbox ls -la`)
    if argv and argv[0] == "sandbox":
        if len(argv) > 1 and argv[1] == "mcp":
            # Launch stdio MCP server
            run_mcp_server()
            return 0

        cmd_args = []
        sb_flags = []
        # `run` is the documented subcommand (`incierge sandbox run -- "<cmd>"`). It must not be
        # evaluated as the first word of the command: "run rm -rf /" is not a destructive
        # command, so the whole line used to come back ALLOW.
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
        description="incierge — Autonomous Zero-Human Operations & Governance Engine",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    subparsers = parser.add_subparsers(dest="subcommand", required=True)

    # init
    p_init = subparsers.add_parser("init", help="Scaffold zero-human governance in repo")
    p_init.add_argument("target", nargs="?", default=".", help="Target directory")
    p_init.add_argument("-f", "--force", action="store_true", help="Overwrite existing files")
    p_init.set_defaults(func=cmd_init)

    # broker
    p_brk = subparsers.add_parser("broker", help="Git concurrency index.lock manager")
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
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
