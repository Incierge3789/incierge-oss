# git_lock_broker/cli.py
from __future__ import annotations

import argparse
import os
from pathlib import Path
import sys
from typing import List

from .broker import GitLockBroker, LockTimeoutError


def main(argv: List[str] | None = None) -> int:
    argv = argv if argv is not None else sys.argv[1:]

    parser = argparse.ArgumentParser(
        prog="git-lock-broker",
        description="Multi-agent Git Concurrency Lock Broker: resolve index.lock contention and reclaim dead locks automatically.",
    )
    parser.add_argument("-C", "--repo", default=os.getcwd(), help="Path to Git repository root (default: current directory)")
    parser.add_argument("-t", "--timeout", type=float, default=10.0, help="Lock acquisition timeout in seconds (default: 10.0)")
    parser.add_argument("-s", "--stale-threshold", type=float, default=30.0, help="Stale lock age threshold in seconds (default: 30.0)")
    parser.add_argument("-v", "--verbose", action="store_true", help="Enable verbose diagnostics")

    subparsers = parser.add_subparsers(dest="command", help="Subcommand to execute")

    # run command
    run_parser = subparsers.add_parser("run", help="Run a git command with automatic lock arbitration and retry")
    run_parser.add_argument("args", nargs=argparse.REMAINDER, help="Command and arguments to execute (e.g. git commit -m 'msg')")

    # status command
    subparsers.add_parser("status", help="Check status of index.lock")

    # reclaim command
    subparsers.add_parser("reclaim", help="Inspect and reclaim dead-PID or expired stale locks")

    args = parser.parse_args(argv)

    broker = GitLockBroker(
        repo_path=args.repo,
        lock_timeout=args.timeout,
        stale_threshold=args.stale_threshold,
        verbose=args.verbose,
    )

    if args.command == "status":
        if not broker.lock_file.exists():
            print(f"OK: {broker.lock_file.name} is not locked (clean).")
            return 0

        pid, age = broker.read_lock_metadata()
        is_alive = broker.is_pid_alive(pid) if pid else None
        status_desc = "ALIVE" if is_alive else ("DEAD" if is_alive is False else "UNKNOWN")
        print(f"LOCKED: {broker.lock_file} exists.")
        print(f"  Holder PID: {pid} ({status_desc})")
        print(f"  Age:        {age:.2f}s (stale threshold: {broker.stale_threshold}s)")
        if is_alive is False or (is_alive is None and age > broker.stale_threshold):
            print("  Verdict:    RECLAIMABLE (stale)")
        elif is_alive and age > broker.stale_threshold:
            print("  Verdict:    ACTIVE (long-held by a live process; not reclaimed)")
        else:
            print("  Verdict:    ACTIVE (in-flight transaction)")
        return 0

    if args.command == "reclaim":
        reclaimed = broker.reclaim_stale_lock_if_needed()
        if reclaimed:
            print(f"Successfully reclaimed stale {broker.lock_file.name}.")
            return 0
        if broker.lock_file.exists():
            print(f"{broker.lock_file.name} is held by an active process; refusing to reclaim.")
            return 1
        print(f"{broker.lock_file.name} does not exist (clean).")
        return 0

    if args.command == "run":
        cmd = args.args
        if cmd and cmd[0] == "--":
            cmd = cmd[1:]
        if not cmd:
            print("Error: No command specified to run. Example: git-lock-broker run git commit -m 'fix'", file=sys.stderr)
            return 1
        res = broker.run_command(cmd)
        if res.stdout:
            sys.stdout.write(res.stdout)
        if res.stderr:
            sys.stderr.write(res.stderr)
        return res.returncode

    # Default fallback if no command provided or direct git command shorthand
    if not args.command and len(argv) > 0:
        cmd = argv
        if cmd[0] in ("commit", "add", "checkout", "merge", "rebase", "pull"):
            cmd = ["git"] + cmd
        res = broker.run_command(cmd)
        if res.stdout:
            sys.stdout.write(res.stdout)
        if res.stderr:
            sys.stderr.write(res.stderr)
        return res.returncode

    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
