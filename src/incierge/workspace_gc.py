# SPDX-License-Identifier: Apache-2.0
# -*- coding: utf-8 -*-
"""incierge.workspace_gc - Workspace GC: reclaim finished git worktrees, orphan lock files and temporary build areas
without ever touching something a live process may still be using.

Everything is scoped to what the caller names: ``--repo`` (its git worktrees) and ``--tmp-root DIR`` (scratch build
areas, repeatable). Nothing outside them is looked at, and a symlink is never followed out of a root.

Candidates
    worktree          a linked worktree of the repository that is clean, not locked, not the main tree, not the
                      current directory, held by no live process and older than ``--min-age``; removed with
                      ``git worktree remove`` (never ``rm`` on a worktree, never with ``--force``).
    worktree_missing  a registered worktree whose directory is gone; removed with ``git worktree prune``.
    lock              a ``*.lock`` / ``*.pid`` file whose recorded PID is dead and that is older than ``--min-age``.
    tmp_area          ``pytest-of-*`` / ``pytest-*`` / ``*.tmp`` directories and cargo ``target/`` directories
                      (a ``CACHEDIR.TAG`` or ``.rustc_info.json`` inside) that no live PID holds, older than
                      ``--min-age``.

Holder rule: a recorded PID that is alive, owned by another user (POSIX ``PermissionError``), or whose liveness cannot
be established, protects the item. Only a PID that is positively gone is reclaimable. A lock file with no recorded PID
is an unknown holder and is protected. Protected items are listed with the reason, never silently dropped.

``--if-needed`` does nothing (rc 0, "not needed", no scan) unless free space is under the waterline or has dropped by
more than ``--drop-gb`` since the last sample ``run`` recorded in the state file.

Exit contract of ``incierge workspace-gc``: 0 = nothing to do or everything reclaimed, 1 = something that should have
been reclaimed was not (or free space is still under the waterline after a run), 2 = unmeasurable (repository
unreadable, root missing, disk usage unreadable; never read as a pass). ``plan`` never deletes.
"""
from __future__ import annotations

import fnmatch
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import time
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple

auto_publish = False   # nothing here publishes or sends anything

SCHEMA = "incierge.workspace_gc.v1"
GIB = 1024 ** 3
DEFAULT_MIN_AGE_S = 6 * 3600
DEFAULT_MIN_FREE_GB = 10.0
DEFAULT_DROP_GB = 5.0
STATE_NAME = "incierge-gc-state.json"
MAX_DEPTH = 3                 # how deep below a --tmp-root candidates are looked for
MAX_HOLDER_BYTES = 256        # a PID / lock file is tiny; anything larger is content, not a holder record
ALIVE, DEAD, UNKNOWN = "alive", "dead", "unknown"
_MANIFEST_LOCKS = frozenset(("cargo.lock", "yarn.lock", "poetry.lock", "pipfile.lock", "composer.lock", "gemfile.lock",
                             "pdm.lock", "uv.lock", "flake.lock", "bun.lock", "mix.lock", "packages.lock"))


class GcUnmeasurable(Exception):
    """The repository, a root or the disk could not be read: the check did not run (CLI rc 2), never a pass."""


# ---------------------------------------------------------------- process liveness (portable)

def pid_state(pid: Any) -> str:
    """``alive`` / ``dead`` / ``unknown`` for a PID. Another user's process (PermissionError) is ``alive``; any
    doubt is ``unknown``. Never uses ``os.kill(pid, 0)`` on Windows (there it would terminate the process)."""
    try:
        pid = int(pid)
    except (TypeError, ValueError):
        return UNKNOWN
    if pid <= 0:
        return UNKNOWN
    if os.name == "nt":
        return _pid_state_windows(pid)
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return DEAD
    except PermissionError:
        return ALIVE
    except OSError:
        return UNKNOWN
    return ALIVE


_ERROR_ACCESS_DENIED = 5
_ERROR_INVALID_PARAMETER = 87
_STILL_ACTIVE = 259
_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000


def _load_kernel32() -> Any:  # pragma: no cover - exercised on Windows only
    """kernel32 with typed calls. ``use_last_error`` makes ``ctypes.get_last_error`` the one reliable error source."""
    import ctypes
    from ctypes import wintypes
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)  # type: ignore[attr-defined]
    k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    k32.OpenProcess.restype = ctypes.c_void_p
    k32.GetExitCodeProcess.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.DWORD)]
    k32.GetExitCodeProcess.restype = wintypes.BOOL
    k32.CloseHandle.argtypes = [ctypes.c_void_p]
    k32.CloseHandle.restype = wintypes.BOOL
    return k32


def _pid_state_windows(pid: int, kernel32: Any = None, get_last_error: Any = None) -> str:
    """Windows liveness: no handle + ERROR_INVALID_PARAMETER is dead, no handle + ACCESS_DENIED is a foreign live
    process, a handle is read through its exit code (STILL_ACTIVE is alive). Anything else is ``unknown``.
    ``kernel32`` and ``get_last_error`` are injectable so the decision is testable on any OS."""
    try:
        import ctypes
        if kernel32 is None:
            kernel32 = _load_kernel32()
        if get_last_error is None:
            get_last_error = ctypes.get_last_error  # type: ignore[attr-defined]
        handle = kernel32.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if not handle:
            err = get_last_error()
            if err == _ERROR_INVALID_PARAMETER:
                return DEAD
            if err == _ERROR_ACCESS_DENIED:
                return ALIVE
            return UNKNOWN
        try:
            from ctypes import wintypes
            code = wintypes.DWORD(0)
            if not kernel32.GetExitCodeProcess(handle, ctypes.byref(code)):
                return UNKNOWN
            return ALIVE if code.value == _STILL_ACTIVE else DEAD
        finally:
            kernel32.CloseHandle(handle)
    except Exception:  # noqa: BLE001 - any failure is "cannot tell", which protects
        return UNKNOWN


def holder_protects(state: str) -> bool:
    """A holder protects its item unless it is positively dead. Unknown liveness protects."""
    return state != DEAD


_PID_PATTERNS = (
    re.compile(r"\A\s*(\d{1,10})\s*(?:\n|\Z)"),            # bare PID on the first line
    re.compile(r"\A\s*(\d{1,10})@\S+"),                    # pid@host
    re.compile(r"(?i)\"?\bpid\"?\s*[=:]\s*\"?(\d{1,10})\b"),  # pid=N, pid: N, {"pid": N}
    re.compile(r"\A\s*(\d{1,10})\s+\S"),                   # "N something"
)


def read_recorded_pid(path: str) -> Tuple[Optional[int], bool]:
    """(pid or None, readable). A file that cannot be read is (None, False): an unknown holder."""
    try:
        with open(path, "rb") as fh:
            raw = fh.read(MAX_HOLDER_BYTES + 1)
    except OSError:
        return None, False
    if len(raw) > MAX_HOLDER_BYTES:
        return None, True
    text = raw.decode("utf-8", "replace")
    for pat in _PID_PATTERNS:
        m = pat.search(text)
        if m:
            return int(m.group(1)), True
    return None, True


def _is_holder_name(name: str) -> bool:
    n = name.lower()
    if n in _MANIFEST_LOCKS:
        return False
    return n.endswith(".lock") or n.endswith(".pid") or n in ("lock", "pid", ".lock", ".pid")


# ---------------------------------------------------------------- live process working directories (best effort)

def live_cwds() -> Tuple[List[str], bool]:
    """(working directories of live processes, scan available). Best effort: /proc on Linux, ``lsof`` where present.
    Windows has no portable equivalent: the scan is reported unavailable and the PID / lock-file checks stand alone."""
    out: List[str] = []
    if os.name == "nt":
        return out, False
    if os.path.isdir("/proc/self"):
        try:
            for ent in os.listdir("/proc"):
                if ent.isdigit():
                    try:
                        out.append(os.readlink("/proc/%s/cwd" % ent))
                    except OSError:
                        continue
            return out, True
        except OSError:
            pass
    try:
        cp = subprocess.run(["lsof", "-a", "-d", "cwd", "-Fn"], capture_output=True, text=True, timeout=20)
    except (OSError, subprocess.SubprocessError):
        return out, False
    if cp.returncode not in (0, 1):
        return out, False
    for line in cp.stdout.splitlines():
        if line.startswith("n/"):
            out.append(line[1:])
    return out, True


def _norm(p: str) -> str:
    return os.path.normcase(os.path.realpath(p))


def _inside(child: str, parent: str) -> bool:
    c, p = _norm(child), _norm(parent)
    return c == p or c.startswith(p.rstrip(os.sep) + os.sep)


# ---------------------------------------------------------------- measuring a tree without following symlinks

def _disk_bytes(st: os.stat_result) -> int:
    blocks = getattr(st, "st_blocks", None)
    return int(blocks) * 512 if blocks is not None else int(st.st_size)


def scan_tree(path: str) -> Dict[str, Any]:
    """Size, newest mtime and PID-bearing files of a tree. Symlinks are measured as links and never entered."""
    total, newest, holders, errors = 0, 0.0, [], 0
    stack = [path]
    while stack:
        d = stack.pop()
        try:
            st = os.lstat(d)
            total += _disk_bytes(st)
            newest = max(newest, st.st_mtime)
            with os.scandir(d) as it:
                entries = list(it)
        except OSError:
            errors += 1
            continue
        for e in entries:
            try:
                est = e.stat(follow_symlinks=False)
            except OSError:
                errors += 1
                continue
            total += _disk_bytes(est)
            newest = max(newest, est.st_mtime)
            if stat.S_ISDIR(est.st_mode):
                stack.append(e.path)
            elif stat.S_ISREG(est.st_mode) and est.st_size <= MAX_HOLDER_BYTES and _is_holder_name(e.name):
                holders.append(e.path)
    return {"bytes": total, "newest_mtime": newest, "holder_files": holders, "errors": errors}


def _holder_block(files: Iterable[str], count_unparsed: bool) -> Optional[str]:
    """Reason a set of PID / lock files protects its owner, or None. A dead recorded PID does not protect."""
    for f in files:
        pid, readable = read_recorded_pid(f)
        if pid is None:
            if count_unparsed or not readable:
                return "holder_unknown: %s records no readable PID" % os.path.basename(f)
            continue
        st = pid_state(pid)
        if holder_protects(st):
            return "live_holder: pid %d is %s (%s)" % (pid, st, os.path.basename(f))
    return None


# ---------------------------------------------------------------- git helpers

def _git(args: Sequence[str], cwd: Optional[str] = None, timeout: float = 60.0) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "--no-optional-locks"] + list(args), cwd=cwd, capture_output=True, text=True, timeout=timeout)


def list_worktrees(repo: str) -> List[Dict[str, Any]]:
    """``git worktree list --porcelain`` as dicts; the first entry is the main tree. Raises GcUnmeasurable."""
    if not os.path.isdir(repo):
        raise GcUnmeasurable("--repo %r is not a directory" % repo)
    try:
        cp = _git(["-C", repo, "worktree", "list", "--porcelain"])
    except (OSError, subprocess.SubprocessError) as exc:
        raise GcUnmeasurable("git could not be run (%s)" % type(exc).__name__)
    if cp.returncode != 0:
        raise GcUnmeasurable("not a readable git repository: %s" % cp.stderr.strip()[:120])
    out: List[Dict[str, Any]] = []
    cur: Dict[str, Any] = {}
    for line in cp.stdout.splitlines() + [""]:
        if not line.strip():
            if cur:
                out.append(cur)
                cur = {}
            continue
        key, _, val = line.partition(" ")
        if key == "worktree":
            cur["path"] = val
        elif key in ("locked", "prunable", "detached", "bare"):
            cur[key] = val or True
        else:
            cur[key] = val
    if not out:
        raise GcUnmeasurable("git listed no worktrees")
    return out


def _git_common_dir(repo: str) -> Optional[str]:
    try:
        cp = _git(["-C", repo, "rev-parse", "--git-common-dir"])
    except (OSError, subprocess.SubprocessError):
        return None
    if cp.returncode != 0 or not cp.stdout.strip():
        return None
    p = cp.stdout.strip()
    return os.path.normpath(p if os.path.isabs(p) else os.path.join(repo, p))


def _admin_dir(wt_path: str) -> Optional[str]:
    """The ``<common>/worktrees/<name>`` directory a linked worktree's ``.git`` file points to."""
    try:
        with open(os.path.join(wt_path, ".git"), "r", encoding="utf-8", errors="replace") as fh:
            first = fh.readline().strip()
    except OSError:
        return None
    if first.startswith("gitdir:"):
        g = first.split(":", 1)[1].strip()
        return os.path.normpath(g if os.path.isabs(g) else os.path.join(wt_path, g))
    return None


# ---------------------------------------------------------------- evaluators: ("candidate", dict) | ("protected", why)

Verdict = Tuple[str, Any]


def _foreign_owner(path: str) -> bool:
    geteuid = getattr(os, "geteuid", None)
    if geteuid is None:
        return False
    try:
        return os.lstat(path).st_uid != geteuid()
    except OSError:
        return False


def _eval_worktree(repo: str, entry: Dict[str, Any], main_path: str, min_age_s: float, now: float,
                   cwds: List[str], cwd_ok: bool) -> Verdict:
    path = entry["path"]
    if _norm(path) == _norm(main_path):
        return "protected", "main_tree"
    if entry.get("bare"):
        return "protected", "bare"
    if entry.get("locked"):
        return "protected", "locked: git worktree lock"
    if not os.path.isdir(path):
        return "candidate", {"bytes": 0, "age_s": 0.0, "kind": "worktree_missing"}
    if os.path.islink(path):
        return "protected", "symlink"
    if _inside(main_path, path):
        return "protected", "contains_main_tree"
    try:
        if _inside(os.getcwd(), path):
            return "protected", "current_directory"
    except OSError:
        return "protected", "current_directory_unreadable"
    if _foreign_owner(path):
        return "protected", "foreign_owner"
    admin = _admin_dir(path)
    holder_files: List[str] = []
    try:
        for name in os.listdir(path):
            fp = os.path.join(path, name)
            if _is_holder_name(name) and os.path.isfile(fp) and os.path.getsize(fp) <= MAX_HOLDER_BYTES:
                holder_files.append(fp)
    except OSError:
        return "protected", "unreadable"
    why = _holder_block(holder_files, count_unparsed=False)
    if why:
        return "protected", why
    if admin and os.path.isdir(admin):
        adm_locks = [os.path.join(admin, n) for n in os.listdir(admin) if n.endswith(".lock")]
        why = _holder_block(adm_locks, count_unparsed=True)   # git's own lock records no PID: unknown holder
        if why:
            return "protected", why
    if any(_inside(c, path) for c in cwds):
        return "protected", "live_holder: a running process has its working directory inside"
    try:
        st = _git(["-C", path, "status", "--porcelain"])
    except (OSError, subprocess.SubprocessError):
        return "protected", "status_unreadable"
    if st.returncode != 0:
        return "protected", "status_unreadable"
    if st.stdout.strip():
        return "protected", "dirty: uncommitted changes"
    if entry.get("detached"):
        try:
            fr = _git(["-C", path, "for-each-ref", "--contains", "HEAD", "--count=1", "refs/heads", "refs/remotes", "refs/tags"])
        except (OSError, subprocess.SubprocessError):
            return "protected", "head_unreadable"
        if fr.returncode != 0 or not fr.stdout.strip():
            return "protected", "detached_head_unreferenced: commits only reachable from this worktree"
    info = scan_tree(path)
    if info["errors"] and not info["bytes"]:
        return "protected", "unreadable"
    newest = info["newest_mtime"]
    for extra in ((admin and os.path.join(admin, "HEAD")), (admin and os.path.join(admin, "index"))):
        if extra:
            try:
                newest = max(newest, os.stat(extra).st_mtime)
            except OSError:
                pass
    age = max(0.0, now - newest)
    if age < min_age_s:
        return "protected", "too_recent: %d s old" % int(age)
    why = _holder_block(info["holder_files"], count_unparsed=False)
    if why:
        return "protected", why
    return "candidate", {"bytes": info["bytes"], "age_s": age, "kind": "worktree"}


def _eval_lock(path: str, min_age_s: float, now: float) -> Verdict:
    try:
        st = os.lstat(path)
    except OSError:
        return "protected", "unreadable"
    if stat.S_ISLNK(st.st_mode):
        return "protected", "symlink"
    if _foreign_owner(path):
        return "protected", "foreign_owner"
    pid, readable = read_recorded_pid(path)
    if pid is None:
        return "protected", "holder_unknown: no readable recorded PID"
    state = pid_state(pid)
    if holder_protects(state):
        return "protected", "live_holder: pid %d is %s" % (pid, state)
    age = max(0.0, now - st.st_mtime)
    if age < min_age_s:
        return "protected", "too_recent: %d s old" % int(age)
    return "candidate", {"bytes": _disk_bytes(st), "age_s": age, "kind": "lock"}


def _eval_area(path: str, min_age_s: float, now: float, cwds: List[str]) -> Verdict:
    if os.path.islink(path):
        return "protected", "symlink"
    if _foreign_owner(path):
        return "protected", "foreign_owner"
    try:
        if _inside(os.getcwd(), path):
            return "protected", "current_directory"
    except OSError:
        return "protected", "current_directory_unreadable"
    info = scan_tree(path)
    why = _holder_block(info["holder_files"], count_unparsed=False)
    if why:
        return "protected", why
    if any(_inside(c, path) for c in cwds):
        return "protected", "live_holder: a running process has its working directory inside"
    age = max(0.0, now - info["newest_mtime"])
    if age < min_age_s:
        return "protected", "too_recent: %d s old" % int(age)
    if info["errors"]:
        return "protected", "unreadable: part of the tree could not be measured"
    return "candidate", {"bytes": info["bytes"], "age_s": age, "kind": "tmp_area"}


def _is_area_dir(parent: str, name: str) -> bool:
    full = os.path.join(parent, name)
    if fnmatch.fnmatchcase(name, "pytest-of-*") or fnmatch.fnmatchcase(name, "pytest-*") or name.endswith(".tmp"):
        return True
    if name == "target":
        return os.path.exists(os.path.join(full, "CACHEDIR.TAG")) or os.path.exists(os.path.join(full, ".rustc_info.json"))
    return False


def _walk_root(root: str) -> Tuple[List[str], List[str]]:
    """(area directories, holder files) below a root, depth-limited, symlinks never entered."""
    areas: List[str] = []
    locks: List[str] = []
    stack = [(root, 0)]
    while stack:
        d, depth = stack.pop()
        try:
            with os.scandir(d) as it:
                entries = list(it)
        except OSError:
            continue
        for e in entries:
            try:
                is_link = e.is_symlink()
                is_dir = e.is_dir(follow_symlinks=False)
                is_file = e.is_file(follow_symlinks=False)
            except OSError:
                continue
            if is_link:
                if _is_area_dir(d, e.name):
                    areas.append(e.path)      # listed as protected (symlink), never entered
                continue
            if is_dir:
                if _is_area_dir(d, e.name):
                    areas.append(e.path)
                elif e.name != ".git" and depth + 1 < MAX_DEPTH:
                    stack.append((e.path, depth + 1))
            elif is_file and _is_holder_name(e.name):
                try:
                    if e.stat(follow_symlinks=False).st_size <= MAX_HOLDER_BYTES:
                        locks.append(e.path)
                except OSError:
                    continue
    return areas, locks


# ---------------------------------------------------------------- the plan

def build_plan(repo: Optional[str], tmp_roots: Sequence[str], min_age_s: float = DEFAULT_MIN_AGE_S,
               now: Optional[float] = None, cwd_provider: Optional[Callable[[], Tuple[List[str], bool]]] = None) -> Dict[str, Any]:
    """Scan only what the caller named and return the plan (never deletes). Raises GcUnmeasurable."""
    if not repo and not tmp_roots:
        raise GcUnmeasurable("name --repo and / or --tmp-root: nothing to look at")
    now = time.time() if now is None else now
    for r in tmp_roots:
        if not os.path.isdir(r):
            raise GcUnmeasurable("--tmp-root %r is not a directory" % r)
    cwds, cwd_ok = (cwd_provider or live_cwds)()
    units: List[Tuple[str, str, Callable[[], Verdict]]] = []

    prune_paths: List[str] = []
    if repo:
        wts = list_worktrees(repo)
        main_path = wts[0]["path"]
        for entry in wts[1:]:
            units.append(("worktree", entry["path"],
                          (lambda e=entry: _eval_worktree(repo, e, main_path, min_age_s, now, cwds, cwd_ok))))
        common = _git_common_dir(repo)
        if common and os.path.isdir(common):
            gd_dirs = [common]
            wdir = os.path.join(common, "worktrees")
            if os.path.isdir(wdir):
                gd_dirs += [os.path.join(wdir, n) for n in sorted(os.listdir(wdir)) if os.path.isdir(os.path.join(wdir, n))]
            for gd in gd_dirs:
                for n in sorted(os.listdir(gd)):
                    fp = os.path.join(gd, n)
                    if n.endswith(".lock") and os.path.isfile(fp) and not os.path.islink(fp):
                        units.append(("lock", fp, (lambda p=fp: _eval_lock(p, min_age_s, now))))
    for root in tmp_roots:
        areas, locks = _walk_root(root)
        for a in areas:
            units.append(("tmp_area", a, (lambda p=a: _eval_area(p, min_age_s, now, cwds))))
        for lk in locks:
            units.append(("lock", lk, (lambda p=lk: _eval_lock(p, min_age_s, now))))

    candidates: List[Dict[str, Any]] = []
    protected: List[Dict[str, str]] = []
    evaluators: Dict[str, Callable[[], Verdict]] = {}
    seen: Set[str] = set()
    for kind, path, fn in units:
        key = _norm(path)
        if key in seen:
            continue
        seen.add(key)
        verdict, val = fn()
        if verdict == "candidate":
            candidates.append({"kind": val["kind"], "path": path, "bytes": int(val["bytes"]), "age_s": round(val["age_s"], 1)})
            evaluators[path] = fn
        else:
            protected.append({"kind": kind, "path": path, "reason": str(val)})
    candidates.sort(key=lambda c: (-c["bytes"], c["path"]))
    return {"candidates": candidates, "protected": protected, "reclaimable_bytes": sum(c["bytes"] for c in candidates),
            "cwd_scan": "available" if cwd_ok else "unavailable", "_evaluators": evaluators, "_repo": repo}


def _public_plan(plan: Dict[str, Any]) -> Dict[str, Any]:
    return {k: v for k, v in plan.items() if not k.startswith("_")}


# ---------------------------------------------------------------- free space, waterline, state

def free_space(path: str) -> Tuple[int, int]:
    try:
        du = shutil.disk_usage(path)
    except OSError as exc:
        raise GcUnmeasurable("disk usage of %r is unreadable (%s)" % (path, type(exc).__name__))
    return int(du.free), int(du.total)


def waterline_hits(free: int, total: int, min_free_gb: Optional[float], min_free_pct: Optional[float]) -> List[str]:
    hits: List[str] = []
    if min_free_gb is not None and free < min_free_gb * GIB:
        hits.append("below_waterline_gb")
    if min_free_pct is not None and total > 0 and free * 100.0 / total < min_free_pct:
        hits.append("below_waterline_pct")
    return hits


def decide_needed(free: int, total: int, last_free: Optional[int], min_free_gb: Optional[float],
                  min_free_pct: Optional[float], drop_gb: float) -> List[str]:
    """The reasons a collection is needed; an empty list means not needed."""
    reasons = waterline_hits(free, total, min_free_gb, min_free_pct)
    if last_free is not None and (last_free - free) > drop_gb * GIB:
        reasons.append("free_space_dropped")
    return reasons


def default_state_path(repo: Optional[str], tmp_roots: Sequence[str]) -> Optional[str]:
    if tmp_roots:
        return os.path.join(tmp_roots[0], STATE_NAME)
    if repo:
        common = _git_common_dir(repo)
        if common:
            return os.path.join(common, STATE_NAME)
    return None


def read_state(path: Optional[str]) -> Tuple[Optional[int], str]:
    """(last recorded free bytes or None, status: none | ok | unreadable)."""
    if not path or not os.path.exists(path):
        return None, "none"
    try:
        with open(path, "r", encoding="utf-8") as fh:
            doc = json.load(fh)
        return int(doc["free_bytes"]), "ok"
    except (OSError, ValueError, KeyError, TypeError):
        return None, "unreadable"


def write_state(path: Optional[str], free: int, total: int, now: float) -> bool:
    if not path:
        return False
    tmp = path + ".tmp-%d" % os.getpid()
    try:
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump({"schema": SCHEMA, "ts": int(now), "free_bytes": free, "total_bytes": total}, fh)
        os.replace(tmp, path)
        return True
    except OSError:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        return False


# ---------------------------------------------------------------- removal

def _rmtree(path: str) -> None:
    def fix(func, p, _exc):  # read-only files (Windows) and unreadable dirs: make writable, retry once
        try:
            os.chmod(p, stat.S_IRWXU)
            func(p)
        except OSError:
            raise
    if sys.version_info >= (3, 12):
        shutil.rmtree(path, onexc=fix)
    else:
        shutil.rmtree(path, onerror=lambda f, p, e: fix(f, p, e))


def _remove_one(cand: Dict[str, Any], repo: Optional[str]) -> Optional[str]:
    """Remove one candidate; None on success, else a short reason."""
    path, kind = cand["path"], cand["kind"]
    try:
        if kind == "worktree":
            cp = _git(["-C", repo or path, "worktree", "remove", path], timeout=300)
            if cp.returncode != 0 or os.path.exists(path):
                return "git worktree remove failed: %s" % (cp.stderr.strip()[:100] or "path still exists")
            return None
        if kind == "lock":
            os.unlink(path)
            return None
        if kind == "tmp_area":
            _rmtree(path)
            return None if not os.path.exists(path) else "path still exists"
    except (OSError, subprocess.SubprocessError) as exc:
        return "%s: %s" % (type(exc).__name__, str(exc)[:80])
    return "unknown kind"


def execute_plan(plan: Dict[str, Any]) -> Dict[str, Any]:
    """Remove the plan's candidates, largest first; each is re-checked right before removal."""
    repo = plan.get("_repo")
    removed: List[Dict[str, Any]] = []
    failed: List[Dict[str, str]] = []
    protected = list(plan["protected"])
    missing = [c for c in plan["candidates"] if c["kind"] == "worktree_missing"]
    for cand in plan["candidates"]:
        if cand["kind"] == "worktree_missing":
            continue
        verdict, val = plan["_evaluators"][cand["path"]]()     # holders may have appeared since the scan
        if verdict != "candidate":
            protected.append({"kind": cand["kind"], "path": cand["path"], "reason": "rechecked: %s" % val})
            continue
        why = _remove_one(cand, repo)
        if why is None:
            removed.append(cand)
        else:
            failed.append({"kind": cand["kind"], "path": cand["path"], "why": why})
    if missing and repo:
        try:
            cp = _git(["-C", repo, "worktree", "prune"], timeout=120)
            still = {_norm(e["path"]) for e in list_worktrees(repo)} if cp.returncode == 0 else None
        except (OSError, subprocess.SubprocessError, GcUnmeasurable):
            still = None
        for cand in missing:
            if still is not None and _norm(cand["path"]) not in still:
                removed.append(cand)
            else:
                failed.append({"kind": "worktree_missing", "path": cand["path"], "why": "git worktree prune left the entry"})
    return {"removed": removed, "failed": failed, "protected": protected}


# ---------------------------------------------------------------- the check

def parse_duration(text: Any) -> float:
    """Seconds from ``30m`` / ``6h`` / ``2d`` / ``90s``; a bare number is hours. Raises ValueError."""
    m = re.fullmatch(r"\s*(\d+(?:\.\d+)?)\s*([smhd]?)\s*", str(text))
    if not m:
        raise ValueError("duration %r is not like 6h / 30m / 2d / 90s" % (text,))
    return float(m.group(1)) * {"s": 1, "m": 60, "h": 3600, "d": 86400, "": 3600}[m.group(2)]


def run_check(action: str, repo: Optional[str], tmp_roots: Sequence[str], min_age_s: float = DEFAULT_MIN_AGE_S,
              if_needed: bool = False, min_free_gb: Optional[float] = DEFAULT_MIN_FREE_GB, min_free_pct: Optional[float] = None,
              drop_gb: float = DEFAULT_DROP_GB, state: Optional[str] = None, now: Optional[float] = None,
              cwd_provider: Optional[Callable[[], Tuple[List[str], bool]]] = None) -> Dict[str, Any]:
    """The whole check as one document. ``plan`` is read-only (it writes no state sample, deletes nothing)."""
    now = time.time() if now is None else now
    doc: Dict[str, Any] = {"schema": SCHEMA, "action": action, "if_needed": bool(if_needed), "result": "pass", "rc": 0,
                           "needed": True, "reasons": [], "candidates": [], "protected": [], "removed": [], "failed": [],
                           "reclaimable_bytes": 0, "reclaimed_bytes": 0}
    try:
        target = tmp_roots[0] if tmp_roots else repo
        if not target:
            raise GcUnmeasurable("name --repo and / or --tmp-root: nothing to look at")
        free, total = free_space(target)
        doc.update(free_bytes=free, total_bytes=total)
        state_path = state or default_state_path(repo, tmp_roots)
        last_free, state_status = read_state(state_path)
        doc["state"] = {"path": state_path, "status": state_status}
        if if_needed:
            reasons = decide_needed(free, total, last_free, min_free_gb, min_free_pct, drop_gb)
            doc["reasons"], doc["needed"] = reasons, bool(reasons)
            if not reasons:
                doc["note"] = "not needed"
                if action == "run":
                    doc["state"]["written"] = write_state(state_path, free, total, now)
                return doc
        plan = build_plan(repo, tmp_roots, min_age_s, now, cwd_provider)
        pub = _public_plan(plan)
        doc.update(candidates=pub["candidates"], protected=pub["protected"], reclaimable_bytes=pub["reclaimable_bytes"],
                   cwd_scan=pub["cwd_scan"])
        if action != "run":
            return doc
        res = execute_plan(plan)
        doc.update(removed=res["removed"], failed=res["failed"], protected=res["protected"],
                   reclaimed_bytes=sum(c["bytes"] for c in res["removed"]))
        free_after, _ = free_space(target)
        doc["free_after_bytes"] = free_after
        doc["state"]["written"] = write_state(state_path, free_after, total, now)
        still_low = bool(if_needed and waterline_hits(free_after, total, min_free_gb, min_free_pct))
        doc["still_under_waterline"] = still_low
        if res["failed"] or still_low:
            doc["result"], doc["rc"] = "fail", 1
        return doc
    except GcUnmeasurable as exc:
        doc.update(result="unmeasurable", rc=2, why=str(exc))
        return doc


def from_workspace_gc(doc: Dict[str, Any], args: Any = None) -> Dict[str, Any]:
    """The six-key prescription of a check document."""
    from .prescription import make

    action = str(doc.get("action") or "plan")
    repro = "incierge workspace-gc %s %s--json" % (action if action in ("plan", "run") else "plan",
                                                   "--repo . " if getattr(args, "repo", None) else "--tmp-root <dir> ")
    if doc.get("result") == "pass":
        return make("pass", 0, next_step="none: reclaimed %d bytes, nothing failed" % int(doc.get("reclaimed_bytes") or 0)
                    if action == "run" else "none: plan lists %d candidate(s)" % len(doc.get("candidates") or []))
    if doc.get("result") == "fail":
        failed = doc.get("failed") or []
        step = ("remove the listed paths by hand or free their holders, then re-run the repro" if failed
                else "free space is still under the waterline: delete large files outside the named roots, then re-run")
        return make("fail", 1, "workspace_gc.%s" % action, repro, [f.get("path") for f in failed], step)
    return make("unmeasurable", 2, "workspace_gc.%s" % action, repro, None,
                "make the named repo / root / disk readable (%s), then re-run the repro" % str(doc.get("why") or "see failed_check")[:60])


def _fmt(n: int) -> str:
    for unit in ("B", "KiB", "MiB", "GiB"):
        if n < 1024 or unit == "GiB":
            return "%d %s" % (n, unit) if unit == "B" else "%.1f %s" % (n, unit)
        n = n / 1024.0
    return str(n)


def render_text(doc: Dict[str, Any]) -> str:
    lines = ["workspace-gc %s: %s (rc %d)" % (doc["action"], doc["result"], doc["rc"])]
    if doc.get("why"):
        lines.append("  unmeasurable: %s" % doc["why"])
    if doc.get("note"):
        lines.append("  %s (free %s)" % (doc["note"], _fmt(int(doc.get("free_bytes") or 0))))
    for c in doc.get("candidates") or []:
        lines.append("  %s %s %s %s" % ("would remove" if doc["action"] == "plan" else "candidate", c["kind"], _fmt(c["bytes"]), c["path"]))
    for c in doc.get("removed") or []:
        lines.append("  removed %s %s %s" % (c["kind"], _fmt(c["bytes"]), c["path"]))
    for f in doc.get("failed") or []:
        lines.append("  FAILED %s %s: %s" % (f["kind"], f["path"], f["why"]))
    for p in doc.get("protected") or []:
        lines.append("  protected %s %s: %s" % (p["kind"], p["path"], p["reason"]))
    if doc.get("candidates") is not None and doc["result"] != "unmeasurable" and doc.get("needed", True):
        lines.append("  reclaimable %s, reclaimed %s" % (_fmt(doc["reclaimable_bytes"]), _fmt(doc["reclaimed_bytes"])))
    return "\n".join(lines)


def run_cli(args: Any) -> int:
    """`incierge workspace-gc plan|run`. rc 0 nothing to do / reclaimed, 1 something not reclaimed, 2 unmeasurable."""
    try:
        min_age = parse_duration(args.min_age)
    except ValueError as exc:
        doc = {"schema": SCHEMA, "action": args.action, "result": "unmeasurable", "rc": 2, "why": str(exc), "candidates": [],
               "protected": [], "removed": [], "failed": [], "reclaimable_bytes": 0, "reclaimed_bytes": 0}
    else:
        doc = run_check(args.action, args.repo, args.tmp_root or [], min_age, bool(args.if_needed), args.min_free_gb,
                        args.min_free_pct, args.drop_gb, args.state)
    if args.prescription:
        print(json.dumps(from_workspace_gc(doc, args), separators=(",", ":")))
    elif args.json:
        print(json.dumps(doc, sort_keys=True, ensure_ascii=False))
    else:
        print(render_text(doc))
    return int(doc["rc"])
