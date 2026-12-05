#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""incierge.broker.lock — Multi-agent Git Concurrency Lock Broker.

Safely resolves Git index.lock contention and dead-process stale locks
without requiring manual human intervention. Zero external dependencies.
"""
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
        except (subprocess.CalledProcessError, FileNotFoundError, OSError):
            dot_git = self.repo / ".git"
            if dot_git.is_dir():
                return dot_git
            if dot_git.is_file():
                try:
                    content = dot_git.read_text(encoding="utf-8").strip()
                except OSError:
                    # Unmeasurable / indeterminate: .git read failed (never read as zero findings)
                    return dot_git
                if content.startswith("gitdir:"):
                    raw = content.split("gitdir:", 1)[1].strip()
                    gpath = Path(raw)
                    return gpath if gpath.is_absolute() else (self.repo / gpath).resolve()
            return dot_git

    def _log(self, msg: str) -> None:
        if self.verbose:
            sys.stderr.write(f"[git-lock-broker] {msg}\n")
            sys.stderr.flush()

    def check_lock(self) -> Dict[str, Any]:
        """Check status of index.lock."""
        if not self.lock_file.exists():
            return {"locked": False, "reason": "No lock file present (scan complete, no lock)"}

        try:
            stat = self.lock_file.stat()
            age = time.time() - stat.st_mtime
        except OSError:
            # Unmeasurable: stat failed (never read as zero findings)
            return {"locked": False, "reason": "Lock file vanished during check"}

        holder_pid, holder_cmd = self._find_lock_holder()
        alive = self._is_pid_alive(holder_pid) if holder_pid else False

        # A live holder is never stale, however old the lock is: breaking it would let a second
        # writer in while the first is still running.
        if holder_pid is not None:
            # Known holder (the broker records its PID): stale only once that process is gone.
            is_stale = (not alive) and age >= 1.0
        else:
            # Unknown holder, e.g. a lock git itself created. git records no PID in index.lock and
            # may close the file while it still owns the lock (hooks run with the lock held), so
            # "no PID found" does not mean "nobody holds it". Treat it as orphaned only when it is
            # older than the stale threshold and no git process is running at all.
            is_stale = age > self.stale_threshold and not git_process_running()
        long_held = alive and age > self.stale_threshold

        return {
            "locked": True,
            "lock_path": str(self.lock_file),
            "age_seconds": round(age, 3),
            "holder_pid": holder_pid,
            "holder_cmd": holder_cmd,
            "holder_alive": alive,
            "is_stale": is_stale,
            "long_held": long_held,
            "reason": f"Lock held by PID {holder_pid} (alive={alive}, age={age:.1f}s, stale={is_stale})",
        }

    def _find_lock_holder(self) -> Tuple[Optional[int], Optional[str]]:
        try:
            content = self.lock_file.read_text(errors="ignore").strip()
            lines = content.splitlines()
            if lines and lines[0].isdigit():
                pid = int(lines[0])
                return pid, "recorded-pid"
        except (OSError, ValueError):
            pass

        # Use lsof on macOS/Linux
        try:
            res = subprocess.run(
                ["lsof", "-t", str(self.lock_file)],
                capture_output=True,
                text=True,
                timeout=2.0,
            )
            if res.returncode == 0 and res.stdout.strip():
                pids = [int(p) for p in res.stdout.splitlines() if p.strip().isdigit()]
                if pids:
                    first_pid = pids[0]
                    cmd = self._get_cmdline(first_pid)
                    return first_pid, cmd
        except (subprocess.TimeoutExpired, FileNotFoundError, OSError):
            pass

        return None, None

    def _is_pid_alive(self, pid: Optional[int]) -> bool:
        if pid is None or pid <= 0:
            return False
        if os.name == "nt":
            try:
                import ctypes

                PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
                STILL_ACTIVE = 259
                handle = ctypes.windll.kernel32.OpenProcess(  # type: ignore[attr-defined]
                    PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid)
                )
                if not handle:
                    err = ctypes.windll.kernel32.GetLastError()  # type: ignore[attr-defined]
                    return err == 5  # ERROR_ACCESS_DENIED => process exists under another user
                try:
                    exit_code = ctypes.c_ulong(0)
                    ok = ctypes.windll.kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code))  # type: ignore[attr-defined]
                    return bool(ok) and exit_code.value == STILL_ACTIVE
                finally:
                    ctypes.windll.kernel32.CloseHandle(handle)  # type: ignore[attr-defined]
            except Exception:
                return False
        try:
            os.kill(pid, 0)
            return True
        except OSError as e:
            return e.errno == errno.EPERM

    def _get_cmdline(self, pid: int) -> Optional[str]:
        try:
            res = subprocess.run(
                ["ps", "-p", str(pid), "-o", "command="],
                capture_output=True,
                text=True,
                timeout=1.0,
            )
            if res.returncode == 0:
                return res.stdout.strip()
        except Exception:
            pass
        return None

    def break_lock_if_stale(self) -> bool:
        status = self.check_lock()
        if not status["locked"]:
            return False

        if status["is_stale"]:
            self._log(f"Recovering stale lock: {status['reason']}")
            try:
                self.lock_file.unlink()
                self._log("Successfully unlinked stale lock file.")
                return True
            except OSError as e:
                self._log(f"Failed to unlink stale lock: {e}")
                return False
        return False

    def acquire(self) -> bool:
        start_time = time.time()
        while True:
            try:
                flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY
                fd = os.open(str(self.lock_file), flags, 0o644)
                with os.fdopen(fd, "w") as f:
                    f.write(f"{os.getpid()}\n")
                self._owned = True
                self._log(f"Acquired index.lock (PID {os.getpid()})")
                return True
            except OSError as e:
                if e.errno != errno.EEXIST:
                    raise

                self.break_lock_if_stale()

                elapsed = time.time() - start_time
                if elapsed >= self.lock_timeout:
                    status = self.check_lock()
                    raise LockTimeoutError(
                        f"Timed out waiting for {self.lock_file} after {elapsed:.2f}s: {status['reason']}"
                    )
                time.sleep(self.poll_interval)

    def release(self) -> bool:
        if not self._owned:
            return False
        try:
            if self.lock_file.exists():
                self.lock_file.unlink()
            self._owned = False
            self._log("Released index.lock")
            return True
        except OSError as e:
            self._log(f"Error releasing lock: {e}")
            return False

    def __enter__(self):
        self.acquire()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.release()
