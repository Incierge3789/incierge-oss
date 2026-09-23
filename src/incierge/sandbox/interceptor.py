#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""incierge.sandbox.interceptor — Portable Semantic & Governance Sandbox.

Autonomous agent runtime command interceptor enforcing the 7 Blocking conditions
(destructive and irreversible operations) via shell tokenization, wrapper peeling,
and path normalization, without external system dependencies.

Rules enforced:
1. `git reset --hard` — irreversible uncommitted work discard
2. `git push --force` / `-f` — remote history destruction
3. `rm -rf /` / root / `$HOME` / parent — catastrophic filesystem deletion
4. `DROP TABLE` / `DROP DATABASE` — database deletion via SQL clients
5. `git clean -f` — untracked working tree file destruction
"""
from __future__ import annotations

import os
import re
import shlex
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional, Set, Tuple

# Fallback regex patterns when shlex cannot tokenize (e.g. unclosed quotes)
BLOCKING_PATTERNS = [
    r"git\s+reset\s+--hard",
    r"git\s+push\s+.*--force",
    r"git\s+push\s+.*-f\b",
    r"rm\s+-(?:rf|fr)\s+[/~]",
    r"drop\s+(?:table|database)\b",
    r"git\s+clean\s+-[a-zA-Z]*f",
]

WRAPPERS = {
    "env": {"-u", "--unset", "-C", "--chdir", "-S", "--split-string"},
    "nohup": set(),
    "nice": {"-n", "--adjustment"},
    "ionice": {"-c", "-n", "-p"},
    "time": {"-f", "-o", "--format", "--output"},
    "command": set(),
    "builtin": set(),
    "sudo": {"-u", "-g", "-U", "-C", "-h", "-p", "-r", "-t", "--user", "--group", "--host", "--prompt"},
    "doas": {"-u", "-C"},
    "exec": {"-a"},
    "caffeinate": {"-t", "-w"},
    "stdbuf": {"-i", "-o", "-e"},
    "chronic": set(),
    "unbuffer": set(),
}
WRAPPERS_WITH_POSITIONAL = {"timeout": {"-k", "-s", "--kill-after", "--signal"}}
XARGS_VALUE_OPTS = {"-n", "-I", "-i", "-P", "-d", "-L", "-s", "-a", "-E", "-l", "--max-args", "--replace",
                    "--max-procs", "--delimiter", "--max-lines", "--max-chars", "--arg-file", "--eof"}
GIT_GLOBAL_VALUE_OPTS = {"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--exec-path", "--super-prefix",
                         "--config-env", "--list-cmds"}
_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_SEPARATORS = {";", "&&", "||", "|", "&", "\n", ";;", "|&", "(", ")", "{", "}", "((", "))", "!"}
_RESERVED = {"if", "then", "else", "elif", "fi", "while", "until", "do", "done", "case", "esac", "for", "select",
             "function", "in", "coproc"}
_PUNCT = set(";&|()<>")
_SQL_CLIENTS = ("psql", "mysql", "mariadb", "sqlite3", "clickhouse-client", "sqlcmd", "mongosh", "cqlsh")
_HEREDOC_RE = re.compile(r"<<-?\s*(['\"]?)([A-Za-z0-9_]+)\1")


@dataclass
class SandboxDecision:
    allowed: bool
    reason: str
    violation_type: Optional[str] = None
    command_head: Optional[str] = None

    def to_dict(self) -> dict:
        return {
            "allowed": self.allowed,
            "reason": self.reason,
            "violation_type": self.violation_type,
            "command_head": self.command_head,
        }


def _newlines_to_separators(s: str) -> str:
    out: List[str] = []
    q: Optional[str] = None
    esc = False
    for c in s:
        if esc:
            out.append(c)
            esc = False
            continue
        if c == "\\" and q != "'":
            out.append(c)
            esc = True
            continue
        if q:
            if c == q:
                q = None
            out.append(c)
            continue
        if c in ("'", '"'):
            q = c
            out.append(c)
            continue
        if c == "\n":
            out.append(" ; ")
            continue
        out.append(c)
    return "".join(out)


def _strip_heredocs(s: str) -> str:
    lines = s.split("\n")
    out: List[str] = []
    i = 0
    while i < len(lines):
        line = lines[i]
        out.append(line)
        m = _HEREDOC_RE.search(line)
        if m and not re.search(r"<<<", line[max(0, m.start() - 1):m.end() + 1]):
            delim = m.group(2)
            i += 1
            while i < len(lines) and lines[i].strip() != delim:
                i += 1
        i += 1
    return "\n".join(out)


def split_commands(target: str) -> List[List[str]]:
    text = _newlines_to_separators(_strip_heredocs(target))
    lex = shlex.shlex(text, posix=True, punctuation_chars=";&|()<>")
    lex.whitespace_split = True
    lex.commenters = ""
    raw = list(lex)
    cmds: List[List[str]] = []
    cur: List[str] = []

    def flush() -> None:
        nonlocal cur
        if cur:
            cmds.append(cur)
        cur = []

    n = len(raw)
    i = 0
    while i < n:
        tok = raw[i]
        nxt = raw[i + 1] if i + 1 < n else ""
        if re.fullmatch(r"\d+", tok) and nxt and set(nxt) <= _PUNCT and any(c in nxt for c in "<>"):
            i += 1
            continue
        if tok and set(tok) <= _PUNCT:
            if any(c in tok for c in "<>"):
                if tok == "<<<":
                    if nxt:
                        cur.append("<<<")
                        cur.append(nxt)
                    i += 2
                    continue
                i += 2 if nxt else 1
                continue
            flush()
            i += 1
            continue
        if tok in _RESERVED:
            flush()
            i += 1
            continue
        cur.append(tok)
        i += 1
    flush()
    return cmds


def _peel_wrappers(cmd: List[str]) -> List[str]:
    while cmd:
        while cmd and _ASSIGN_RE.match(cmd[0]):
            cmd = cmd[1:]
        if not cmd:
            break
        head = cmd[0]
        if head in WRAPPERS:
            val_opts = WRAPPERS[head]
            i = 1
            while i < len(cmd):
                tok = cmd[i]
                if tok == "--":
                    i += 1
                    break
                if tok.startswith("-"):
                    if any(tok == o or tok.startswith(f"{o}=") for o in val_opts):
                        i += 1 if any(tok.startswith(f"{o}=") for o in val_opts) else 2
                    else:
                        i += 1
                else:
                    break
            cmd = cmd[i:]
            continue
        if head in WRAPPERS_WITH_POSITIONAL:
            val_opts = WRAPPERS_WITH_POSITIONAL[head]
            i = 1
            while i < len(cmd):
                tok = cmd[i]
                if tok == "--":
                    i += 1
                    break
                if tok.startswith("-"):
                    if any(tok == o or tok.startswith(f"{o}=") for o in val_opts):
                        i += 1 if any(tok.startswith(f"{o}=") for o in val_opts) else 2
                    else:
                        i += 1
                else:
                    i += 1
                    break
            cmd = cmd[i:]
            continue
        if head == "xargs":
            i = 1
            while i < len(cmd):
                tok = cmd[i]
                if tok == "--":
                    i += 1
                    break
                if tok.startswith("-"):
                    if any(tok == o or tok.startswith(f"{o}=") for o in XARGS_VALUE_OPTS):
                        i += 1 if any(tok.startswith(f"{o}=") for o in XARGS_VALUE_OPTS) else 2
                    else:
                        i += 1
                else:
                    break
            cmd = cmd[i:]
            continue
        break
    return cmd


def _is_temp_dir(norm: str) -> bool:
    tmps = ["/tmp", "/private/tmp", "/var/folders"]
    tmpdir = os.environ.get("TMPDIR")
    if tmpdir:
        tmps.append(os.path.normpath(tmpdir))
    for t in tmps:
        if norm == t or norm.startswith(t + "/"):
            return True
    return False


def _check_rm_rf(cmd: List[str], cwd: Optional[str] = None) -> Optional[str]:
    head = cmd[0]
    if head not in ("rm", "/bin/rm", "/usr/bin/rm"):
        return None
    has_r = False
    has_f = False
    targets = []
    i = 1
    after_double_dash = False
    while i < len(cmd):
        tok = cmd[i]
        if not after_double_dash and tok == "--":
            after_double_dash = True
            i += 1
            continue
        if not after_double_dash and tok.startswith("-") and tok != "-":
            if any(c in tok for c in "rR"):
                has_r = True
            if "f" in tok:
                has_f = True
            i += 1
            continue
        targets.append(tok)
        i += 1
    if not (has_r and has_f):
        return None
    home = os.path.expanduser("~")
    for t in targets:
        if t in ("/", "/*", "~", "~/", "$HOME", "${HOME}"):
            return f"rm -rf on root/home: {t}"
        if t == ".git" or t.endswith("/.git") or "/.git/" in t:
            return f"rm -rf on git database: {t}"
        norm = os.path.normpath(t)
        if _is_temp_dir(norm):
            continue
        if t.startswith("/") or t.startswith("~") or t.startswith("$HOME"):
            if norm in ("/", home):
                return f"rm -rf on critical boundary: {t}"
            parts = norm.split("/")
            if len(parts) <= 3 and not _is_temp_dir(norm):
                return f"rm -rf on shallow system path: {t}"
        if norm == ".." or norm.startswith("../.."):
            return f"rm -rf on parent traversal: {t}"
    return None


def _check_git(cmd: List[str]) -> Optional[str]:
    head = cmd[0]
    if head not in ("git", "/usr/bin/git", "/usr/local/bin/git", "/opt/homebrew/bin/git"):
        return None
    i = 1
    while i < len(cmd):
        tok = cmd[i]
        if tok == "--":
            i += 1
            break
        if tok.startswith("-"):
            if any(tok == o or tok.startswith(f"{o}=") for o in GIT_GLOBAL_VALUE_OPTS):
                i += 1 if any(tok.startswith(f"{o}=") for o in GIT_GLOBAL_VALUE_OPTS) else 2
            else:
                i += 1
        else:
            break
    git_sub = cmd[i:]
    if not git_sub:
        return None
    subcmd = git_sub[0]
    sub_args = git_sub[1:]
    if subcmd == "reset" and "--hard" in sub_args:
        return "git reset --hard is irreversible uncommitted discard"
    if subcmd == "push":
        has_f = any(a in ("-f", "--force") for a in sub_args)
        has_lease = any(a.startswith("--force-with-lease") for a in sub_args)
        if has_f and not has_lease:
            return "git push --force destroys remote upstream history"
    if subcmd == "clean":
        for a in sub_args:
            if a.startswith("-") and "f" in a:
                return "git clean -f irreversibly removes untracked working files"
    return None


def _check_sql(cmd: List[str]) -> Optional[str]:
    full_cmd = " ".join(cmd)
    if any(re.search(rf"\b{re.escape(client)}\b", full_cmd) for client in _SQL_CLIENTS):
        if re.search(r"\bdrop\s+(?:table|database)\b", full_cmd, re.IGNORECASE):
            return "DROP TABLE / DATABASE execution detected"
    return None


def evaluate_command(command: str, cwd: Optional[str] = None) -> SandboxDecision:
    """Evaluate a shell command string against the 7 Blocking conditions."""
    if not command or not command.strip():
        return SandboxDecision(allowed=True, reason="Empty command", command_head="")

    # 1. Shell tokenization
    try:
        cmds = split_commands(command)
    except ValueError as e:
        cmd_lower = command.lower()
        for pat in BLOCKING_PATTERNS:
            if re.search(pat, cmd_lower):
                return SandboxDecision(
                    allowed=False,
                    reason=f"Blocked by conservative pattern match ({pat}): parse error ({e})",
                    violation_type="unparseable_command_match",
                )
        return SandboxDecision(allowed=True, reason=f"Allowed with shlex parse warning: {e}")

    if not cmds:
        return SandboxDecision(allowed=True, reason="No executable tokens (走査結果 0 件)", command_head="")

    for c in cmds:
        peeled = _peel_wrappers(c)
        if not peeled:
            continue
        head = peeled[0]

        git_viol = _check_git(peeled)
        if git_viol:
            return SandboxDecision(
                allowed=False,
                reason=f"7 Blocking Condition violated: {git_viol}",
                violation_type="git_destructive_operation",
                command_head=head,
            )

        rm_viol = _check_rm_rf(peeled, cwd=cwd)
        if rm_viol:
            return SandboxDecision(
                allowed=False,
                reason=f"7 Blocking Condition violated: {rm_viol}",
                violation_type="filesystem_destructive_operation",
                command_head=head,
            )

        sql_viol = _check_sql(peeled)
        if sql_viol:
            return SandboxDecision(
                allowed=False,
                reason=f"7 Blocking Condition violated: {sql_viol}",
                violation_type="sql_destructive_operation",
                command_head=head,
            )

    return SandboxDecision(
        allowed=True,
        reason="Command passed semantic sandbox verification (0 件と読まない・検証完了)",
        command_head=cmds[0][0] if cmds and cmds[0] else "",
    )
