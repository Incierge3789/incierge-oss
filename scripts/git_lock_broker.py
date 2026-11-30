#!/usr/bin/env python3
"""git-lock-broker — Standalone Zero-Dependency Git Concurrency Lock Broker.

Automatically resolves .git/index.lock contention and reclaims dead-PID stale locks.
MIT License (c) incierge contributors.
"""
# git_lock_broker/broker.py
from __future__ import annotations

import errno
import os
from pathlib import Path
import re
import subprocess
import sys
import time
from typing import Optional, Tuple, List, Dict, Any


def git_process_running() -> bool:
    """True if any process named ``git`` is running, or if that cannot be determined.

    Used before reclaiming a lock whose holder is unknown. Not being able to tell counts as
    "running": the safe mistake is to wait, not to delete a lock git may still own.
    """
    if os.name == "nt":
        try:
            res = subprocess.run(
                ["tasklist", "/FI", "IMAGENAME eq git.exe", "/NH"],
                capture_output=True,
                text=True,
                timeout=3.0,
            )
        except (OSError, subprocess.TimeoutExpired):
            return True
        if res.returncode != 0:
            return True
        return "git.exe" in res.stdout.lower()

    try:
        res = subprocess.run(["pgrep", "-x", "git"], capture_output=True, text=True, timeout=2.0)
    except (OSError, subprocess.TimeoutExpired):
        return True
    if res.returncode == 1:          # pgrep: no process matched
        return False
    return True                      # 0 = matched; anything else = could not tell


class LockTimeoutError(RuntimeError):
    """Raised when a lock cannot be acquired within the timeout period."""
    pass


class GitLockBroker:
    """Multi-agent Git Concurrency Lock Broker.

    Safely resolves Git index.lock contention and dead-process stale locks
    without requiring manual human intervention. Zero external dependencies.
    """

    def __init__(
        self,
        repo_path: Optional[str | Path] = None,
        lock_timeout: float = 10.0,
        stale_threshold: float = 30.0,
        poll_interval: float = 0.05,
        verbose: bool = False,
    ):
        self.repo = Path(repo_path or os.getcwd()).resolve()
        self.lock_timeout = float(os.environ.get("GIT_LOCK_TIMEOUT", lock_timeout))
        self.stale_threshold = float(os.environ.get("GIT_LOCK_STALE_THRESHOLD", stale_threshold))
        self.poll_interval = float(os.environ.get("GIT_LOCK_POLL_INTERVAL", poll_interval))
        self.verbose = verbose or (os.environ.get("GIT_LOCK_VERBOSE", "0").lower() in ("1", "true", "yes"))

        self.gitdir = self._resolve_gitdir()
        self.index_file = self.gitdir / "index"
        self.lock_file = self.gitdir / "index.lock"
        self._owned = False

    def _resolve_gitdir(self) -> Path:
        try:
            p = subprocess.run(
                ["git", "-C", str(self.repo), "rev-parse", "--absolute-git-dir"],
                capture_output=True,
                check=True,
                text=True,
            )
            return Path(p.stdout.strip())
        except (subprocess.CalledProcessError, FileNotFoundError):
            dot_git = self.repo / ".git"
            if dot_git.is_dir():
                return dot_git
            if dot_git.is_file():
                content = dot_git.read_text().strip()
                if content.startswith("gitdir:"):
                    return Path(content.split(":", 1)[1].strip()).resolve()
            return dot_git

    def log(self, msg: str) -> None:
        if self.verbose:
            print(f"[git-lock-broker] {msg}", file=sys.stderr)

    @staticmethod
    def is_pid_alive(pid: int) -> bool:
        """Verify whether a PID is currently alive."""
        if pid <= 0:
            return False
        if os.name == "nt":
            try:
                import ctypes

                handle = ctypes.windll.kernel32.OpenProcess(0x1000, False, int(pid))  # type: ignore[attr-defined]
                if not handle:
                    return ctypes.windll.kernel32.GetLastError() == 5  # type: ignore[attr-defined]
                try:
                    code = ctypes.c_ulong(0)
                    ok = ctypes.windll.kernel32.GetExitCodeProcess(handle, ctypes.byref(code))  # type: ignore[attr-defined]
                    return bool(ok) and code.value == 259
                finally:
                    ctypes.windll.kernel32.CloseHandle(handle)  # type: ignore[attr-defined]
            except Exception:
                return False
        try:
            os.kill(pid, 0)
            return True
        except OSError as err:
            if err.errno == errno.ESRCH:
                return False
            if err.errno == errno.EPERM:
                return True
            return False

    def read_lock_metadata(self, lock_path: Optional[Path] = None) -> Tuple[Optional[int], float]:
        """Inspect lockfile to retrieve (holder_pid, age_in_seconds)."""
        target = lock_path or self.lock_file
        if not target.exists():
            return None, 0.0

        try:
            st = target.stat()
            age = time.time() - st.st_mtime
        except OSError:
            return None, 0.0

        pid = None
        try:
            content = target.read_text(errors="ignore").strip()
            m = re.search(r"pid[:=]?\s*(\d+)", content, re.IGNORECASE)
            if m:
                pid = int(m.group(1))
            elif content.isdigit():
                pid = int(content)
        except Exception:
            pass

        return pid, age

    def reclaim_stale_lock_if_needed(self, lock_path: Optional[Path] = None) -> bool:
        """Check lockfile and reclaim it if holder process is dead or aged past threshold.

        Returns True if a stale lock was reclaimed/removed, False otherwise.
        """
        target = lock_path or self.lock_file
        if not target.exists():
            return False

        pid, age = self.read_lock_metadata(target)

        should_reclaim = False
        reason = ""

        if pid is not None:
            # A live holder is never reclaimed, however old the lock is: taking it would break
            # mutual exclusion for a writer that is still running. Age only matters when the
            # holder is dead or unknown.
            if not self.is_pid_alive(pid):
                should_reclaim = True
                reason = f"holder PID {pid} is terminated (dead process)"
            elif age > self.stale_threshold:
                self.log(f"lock held by live PID {pid} for {age:.1f}s (> {self.stale_threshold}s); not reclaimed")
        else:
            # Unknown holder, e.g. a lock git itself created: git records no PID and may close the
            # file while it still owns the lock (hooks run with the lock held). Reclaim only when
            # the lock is older than the threshold and no git process is running at all.
            if age > self.stale_threshold and not git_process_running():
                should_reclaim = True
                reason = f"orphaned lockfile with unknown PID aged {age:.1f}s (> {self.stale_threshold}s), no git process running"
            elif age > self.stale_threshold:
                self.log(f"lock with unknown holder aged {age:.1f}s; a git process is running, not reclaimed")

        if should_reclaim:
            try:
                target.unlink()
                self.log(f"RECLAIMED stale lockfile {target.name} ({reason})")
                return True
            except OSError as err:
                self.log(f"Failed to unlink {target.name}: {err}")
                return False

        return False

    def acquire(self, timeout: Optional[float] = None) -> bool:
        """Acquire the index lock with automatic stale lock reclamation and retry backoff."""
        if self._owned:
            return True

        timeout = self.lock_timeout if timeout is None else timeout
        deadline = time.monotonic() + timeout
        attempts = 0

        while True:
            attempts += 1
            self.reclaim_stale_lock_if_needed()

            try:
                fd = os.open(str(self.lock_file), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                payload = "pid=" + str(os.getpid()) + "\\ntime=" + str(time.time()) + "\\nbroker=git-lock-broker\\n"
                os.write(fd, payload.encode("utf-8"))
                os.close(fd)
                self._owned = True
                self.log(f"Acquired {self.lock_file.name} (PID: {os.getpid()}) in {attempts} attempt(s)")
                return True
            except FileExistsError:
                pass
            except OSError as err:
                self.log(f"Unexpected error acquiring lock: {err}")

            reclaimed = self.reclaim_stale_lock_if_needed()
            if reclaimed:
                continue

            remaining = deadline - time.monotonic()
            if remaining <= 0:
                pid, age = self.read_lock_metadata()
                holder_desc = f"PID {pid}" if pid else "unknown process"
                raise LockTimeoutError(
                    f"Failed to acquire index.lock after {timeout:.1f}s (held by {holder_desc}, age {age:.1f}s: {self.lock_file})"
                )

            time.sleep(min(self.poll_interval, remaining))

    def release(self) -> None:
        """Release the lockfile if owned by this broker."""
        if not self._owned:
            return

        try:
            if self.lock_file.exists():
                self.lock_file.unlink()
                self.log(f"Released {self.lock_file.name}")
        except OSError as err:
            self.log(f"Error releasing lockfile: {err}")
        finally:
            self._owned = False

    def __enter__(self) -> GitLockBroker:
        self.acquire()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.release()

    def run_command(self, cmd: List[str], timeout: Optional[float] = None) -> subprocess.CompletedProcess:
        """Run any Git command with automatic lock contention mediation and retry loop.

        If the command fails due to index.lock contention, this broker reclaims dead locks
        and retries until the command succeeds or timeout expires.
        """
        timeout = self.lock_timeout if timeout is None else timeout
        deadline = time.monotonic() + timeout
        attempt = 0

        while True:
            attempt += 1
            self.reclaim_stale_lock_if_needed()

            res = subprocess.run(cmd, cwd=str(self.repo), capture_output=True, text=True)
            if res.returncode == 0:
                return res

            err_out = (res.stderr + " " + res.stdout).lower()
            is_lock_error = ("index.lock" in err_out or ".git/index.lock" in err_out) and (
                "file exists" in err_out or "cannot lock" in err_out or "unable to create" in err_out
            )

            if not is_lock_error:
                return res

            self.log(f"Command failed with index.lock contention (attempt {attempt}): {' '.join(cmd)}")

            reclaimed = self.reclaim_stale_lock_if_needed()
            if reclaimed:
                continue

            if time.monotonic() >= deadline:
                self.log(f"Timed out waiting for index.lock ({timeout}s). Last error: " + res.stderr)
                return res

            time.sleep(self.poll_interval)


# git_lock_broker/cli.py

import argparse
import os
from pathlib import Path
import sys
from typing import List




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
        if not is_alive or age > broker.stale_threshold:
            print("  Verdict:    RECLAIMABLE (stale)")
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

