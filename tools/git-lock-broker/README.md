# git-lock-broker 🔒⚡

**The Zero-Dependency Concurrency Broker for Git in Multi-Agent Environments.**

Auto-reclaim dead `index.lock` files, mediate concurrent Git writes with exponential backoff, and end `fatal: Unable to create '.../.git/index.lock': File exists` forever.

[![Evidence](https://img.shields.io/badge/incierge.jp-Claim%20Verified-brightgreen)](https://incierge.jp/claims/autonomous-git-concurrency-lock-broker/)
[![Python](https://img.shields.io/badge/python-3.8+-blue.svg)]()
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-success)]()
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)]()

---

## The Problem

When multiple autonomous agents (Cursor, Claude Code, Aider, Codex, GitHub Actions, pre-commit hooks, or background watchers) run simultaneously in the same Git workspace:

1. **Lock Collisions**: Two agents attempt `git commit` or `git add` at the exact same millisecond. Git fails immediately with:
   ```text
   fatal: Unable to create '/path/to/.git/index.lock': File exists.
   Another git process seems to be running in this repository...
   ```
2. **Orphaned / Stale Locks**: An agent crashes, times out, or is cancelled (`SIGKILL` / `SIGTERM`), leaving an orphaned `.git/index.lock` behind. All subsequent operations are permanently blocked until a human developer notices and manually runs `rm .git/index.lock`.

## The Solution

`git-lock-broker` is a lightweight, zero-dependency broker designed specifically for autonomous multi-agent environments:

- **Dead-PID Liveness Verification**: Checks whether the process holding the lock is still alive via kernel signaling (`os.kill(pid, 0)`). If the process terminated, the stale lock is safely and immediately reclaimed.
- **Atomic Concurrency Arbitration**: Uses atomic lock creation (`O_CREAT | O_EXCL`) with process attribution.
- **Exponential Backoff & Retry**: In-flight transactions are allowed to complete gracefully while concurrent operations wait and retry.
- **Zero Configuration**: Works out of the box with standard Git commands.

---

## Quickstart

### 1. Installation

```bash
# Standalone zero-dependency wrapper script from the repository tag:
curl -sSL https://raw.githubusercontent.com/Incierge3789/incierge-oss/v0.2.0/scripts/git_lock_broker.py -o /usr/local/bin/git-lock-broker
chmod +x /usr/local/bin/git-lock-broker

# (The parent toolkit is also on PyPI via `pip install incierge`, providing `incierge broker status|break-stale`.)
```

### 2. Usage as a Git Wrapper

Simply prefix any conflicting Git command with `git-lock-broker run`:

```bash
git-lock-broker run git commit -m "feature: autonomous agent work"
git-lock-broker run git add src/
```

Or use the direct shorthand:
```bash
git-lock-broker commit -m "feature: autonomous agent work"
```

### 3. Check & Reclaim Status

Check whether your workspace is currently locked and inspect the holder process:

```bash
git-lock-broker status
# Output:
# LOCKED: /path/to/.git/index.lock exists.
#   Holder PID: 84920 (DEAD)
#   Age:        14.2s (stale threshold: 30.0s)
#   Verdict:    RECLAIMABLE (stale)
```

Clean up any stale locks without risking live processes:
```bash
git-lock-broker reclaim
```

---

## Python API

You can also use `git-lock-broker` programmatically inside your AI agent loops:

```python
from git_lock_broker import GitLockBroker

broker = GitLockBroker(repo_path=".", lock_timeout=10.0, stale_threshold=30.0)

# Option 1: Context Manager
with broker:
    # Safely perform Git operations under exclusive lock
    subprocess.run(["git", "add", "."])
    subprocess.run(["git", "commit", "-m", "automated step"])

# Option 2: Transparent Command Execution
res = broker.run_command(["git", "commit", "-m", "safe commit"])
print(res.returncode)
```

---

## Formal Verification & Public Evidence

This tool was extracted directly from the self-driving core of **incierge**, an AI-native operating system designed to run with zero human manual intervention.

Its reliability under concurrent load and dead-process fault injection is publicly tracked and verified on the **incierge.jp** public evidence surface:
- **Claim**: [`claim/autonomous-git-concurrency-lock-broker`](https://incierge.jp/claims/autonomous-git-concurrency-lock-broker/)
- **Regression Evidence**: 18/18 concurrency and fault-injection test suites passed with 0 unhandled lock exceptions.

---

## License

MIT License. Free and open source for all developers and AI agents.
