#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""incierge.sandbox.interceptor — Portable Semantic & Governance Sandbox.

Autonomous agent runtime command interceptor enforcing Blocking Conditions 1-5
(five classes of destructive and irreversible commands; conditions 6-7 are separate repo scripts) via shell tokenization, wrapper peeling,
and path normalization, without external system dependencies.

Rules enforced:
1. `git reset --hard` — irreversible uncommitted work discard
2. `git push --force` / `-f` (also combined short flags such as `-vf`), `+<refspec>`, `--mirror`
   — remote history destruction
3. `rm -rf /` / root / `$HOME` / parent — catastrophic filesystem deletion
4. `DROP TABLE` / `DROP DATABASE` — database deletion via SQL clients
5. `git clean -f` — untracked working tree file destruction

Nested execution is evaluated with the same rules, recursively: command substitution
(`$(...)` and backticks, including inside double quotes), `sh -c` / `bash -c` style
scripts, `eval`, and here-documents fed to a shell. Nesting deeper than
`MAX_NESTING_DEPTH` is blocked rather than trusted.
"""
from __future__ import annotations

import os
import posixpath
import re
import shlex
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional, Set, Tuple

# Fallback regex patterns when shlex cannot tokenize (e.g. unclosed quotes)
# `git` followed by any global options (`-C <path>`, `-c k=v`, `--git-dir=...`, `-p`) before the subcommand.
_GIT = r"git(?:\s+(?:-[Cc]\s+\S+|--[\w-]+(?:=\S+)?|-\w))*\s+"
BLOCKING_PATTERNS = [
    _GIT + r"reset\s+--hard",
    _GIT + r"push\s+.*--force(?!-with-lease)",
    _GIT + r"push\s+.*-f\b",
    _GIT + r"push\s+(?:.*\s)?-[a-z]*f[a-z]*(?:\s|$)",
    _GIT + r"push\s+.*\s\+\S",
    _GIT + r"push\s+.*--mirror",
    r"rm\s+-(?:rf|fr)\s+[/~]",
    r"drop\s+(?:table|database)\b",
    _GIT + r"clean\s+-[a-zA-Z]*f",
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
_SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "fish"}
_SHELL_VALUE_OPTS = {"-o", "+o", "-O", "+O"}
MAX_NESTING_DEPTH = 4
# Constructs that execute text: command substitution, a shell or `eval` / `source` invoked anywhere
# (`sh -c`, `| bash`, `bash <<EOF`). Searched outside single quotes, where they are inert.
_EXEC_CONSTRUCT_RE = re.compile(  # path-qualified shells (`/bin/sh`, `/usr/bin/env bash`) count too
    r"\$\(|`|(?<![\w.-])(?:ba|z|da|k|fi)?sh(?![\w.-])|(?<![\w-])(?:eval|source)(?![\w-])")
_SINGLE_QUOTED_RE = re.compile(r"'[^']*'")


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


def _shell_heredoc_bodies(s: str) -> List[str]:
    """Bodies of here-documents whose consuming command is a shell (or `eval`).

    `_strip_heredocs` drops every body so that data written with `cat <<EOF > file`
    is not mistaken for commands. A body fed to `bash <<EOF` *is* executed, so it
    must be evaluated like any other script.
    """
    lines = s.split("\n")
    bodies: List[str] = []
    i = 0
    while i < len(lines):
        line = lines[i]
        m = _HEREDOC_RE.search(line)
        if m and not re.search(r"<<<", line[max(0, m.start() - 1):m.end() + 1]):
            delim = m.group(2)
            body: List[str] = []
            i += 1
            while i < len(lines) and lines[i].strip() != delim:
                body.append(lines[i])
                i += 1
            try:
                head_cmds = split_commands(line[:m.start()])
            except ValueError:
                head_cmds = [["sh"]]  # cannot tell the consumer: treat the body as executed
            consumer = _peel_wrappers(head_cmds[-1]) if head_cmds else []
            if consumer and (os.path.basename(consumer[0]) in _SHELLS or consumer[0] == "eval"):
                bodies.append("\n".join(body))
        i += 1
    return bodies


def _substitutions(s: str) -> List[str]:
    """Bodies of `$(...)` and backtick command substitutions outside single quotes.

    Double quotes do not stop substitution in POSIX shells, so bodies inside
    double-quoted strings are returned too. Nested substitutions are reached by
    the recursive evaluation of each body.
    """
    out: List[str] = []
    i, n = 0, len(s)
    state = "normal"  # normal | single | double
    while i < n:
        c = s[i]
        if state == "single":
            if c == "'":
                state = "normal"
            i += 1
            continue
        if c == "\\":
            i += 2
            continue
        if state == "normal" and c == "'":
            state = "single"
            i += 1
            continue
        if c == '"':
            state = "double" if state == "normal" else "normal"
            i += 1
            continue
        if c == "$" and i + 1 < n and s[i + 1] == "(" and not (i + 2 < n and s[i + 2] == "("):
            depth, j = 1, i + 2
            while j < n and depth:
                if s[j] == "(":
                    depth += 1
                elif s[j] == ")":
                    depth -= 1
                j += 1
            out.append(s[i + 2:j - 1] if depth == 0 else s[i + 2:])
            i = j
            continue
        if c == "`":
            j = i + 1
            while j < n and s[j] != "`":
                j += 2 if s[j] == "\\" else 1
            out.append(s[i + 1:j])
            i = j + 1
            continue
        i += 1
    return [b for b in out if b.strip()]


def _nested_script(cmd: List[str]) -> Optional[str]:
    """Script text executed by `sh -c <script>` style shells or by `eval`, if any."""
    head = os.path.basename(cmd[0])
    if head == "eval":
        return " ".join(cmd[1:])
    if head not in _SHELLS:
        return None
    i = 1
    while i < len(cmd):
        tok = cmd[i]
        if tok in _SHELL_VALUE_OPTS:
            i += 2
            continue
        if tok.startswith("-") and not tok.startswith("--") and "c" in tok[1:]:
            return cmd[i + 1] if i + 1 < len(cmd) else ""
        if tok.startswith(("-", "+")):
            i += 1
            continue
        return None  # a script file operand: its content is outside this sandbox's view
    return None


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
    for env_key in ("TMPDIR", "TEMP", "TMP"):
        tmpdir = os.environ.get(env_key)
        if tmpdir:
            tmps.append(posixpath.normpath(tmpdir.replace("\\", "/")))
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
    home = posixpath.normpath(os.path.expanduser("~").replace("\\", "/"))
    for t in targets:
        t_posix = t.replace("\\", "/")
        if t_posix in ("/", "/*", "~", "~/", "$HOME", "${HOME}", "%USERPROFILE%") or re.match(
            r"^[A-Za-z]:/?\*?$", t_posix
        ):
            return f"rm -rf on root/home: {t}"
        if t_posix == ".git" or t_posix.endswith("/.git") or "/.git/" in t_posix:
            return f"rm -rf on git database: {t}"
        norm = posixpath.normpath(t_posix)
        if _is_temp_dir(norm):
            continue
        if t_posix.startswith("/") or t_posix.startswith("~") or t_posix.startswith("$HOME"):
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
        # `-f` also hides inside combined short flags (`-vf`, `-fu`); `+<refspec>` forces that ref
        # regardless of flags; `--mirror` overwrites and prunes every remote ref.
        has_f = any(a == "--force" or (a.startswith("-") and not a.startswith("--") and "f" in a[1:])
                    for a in sub_args)
        has_lease = any(a.startswith("--force-with-lease") for a in sub_args)
        if has_f and not has_lease:
            return "git push --force destroys remote upstream history"
        if any(len(a) > 1 and a.startswith("+") for a in sub_args):
            return "git push +<refspec> force-updates remote history"
        if "--mirror" in sub_args:
            return "git push --mirror overwrites and prunes remote refs"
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


def _execution_backstop(command: str) -> Optional[str]:
    """Fail-closed backstop for nested execution the structural parser may mis-read.

    Shell grammar inside substitutions and here-documents (quoted parentheses, a here-document
    piped into `sh`, ...) is too rich to parse exactly with a lexer. Rather than chase each
    spelling, block when text that *executes* is present outside single quotes and a destructive
    operation appears anywhere in the command. Plain data such as `echo 'git reset --hard'` or a
    here-document written to a file carries no execution construct and stays allowed.
    """
    if not _EXEC_CONSTRUCT_RE.search(_SINGLE_QUOTED_RE.sub(" ", command)):
        return None
    low = command.lower()
    for pat in BLOCKING_PATTERNS:
        if re.search(pat, low):
            return pat
    return None


def _backstop_type(pattern: str) -> str:
    if pattern.startswith("git"):
        return "git_destructive_operation"
    if pattern.startswith("rm"):
        return "filesystem_destructive_operation"
    return "sql_destructive_operation"


def _nested_block(inner: SandboxDecision) -> SandboxDecision:
    return SandboxDecision(
        allowed=False,
        reason=f"Nested execution: {inner.reason}",
        violation_type=inner.violation_type,
        command_head=inner.command_head,
    )


def evaluate_command(command: str, cwd: Optional[str] = None, _depth: int = 0) -> SandboxDecision:
    """Evaluate a shell command string against Blocking Conditions 1-5 (lexical match)."""
    if not command or not command.strip():
        return SandboxDecision(allowed=True, reason="Empty command", command_head="")
    if _depth > MAX_NESTING_DEPTH:
        return SandboxDecision(
            allowed=False,
            reason=f"Nested execution deeper than {MAX_NESTING_DEPTH} levels is not evaluated",
            violation_type="nesting_too_deep",
        )

    # 0. Nested execution runs with the same rules: command substitution and here-documents
    #    fed to a shell. `sh -c` / `eval` scripts are handled per command below.
    for body in _substitutions(command) + _shell_heredoc_bodies(command):
        inner = evaluate_command(body, cwd=cwd, _depth=_depth + 1)
        if not inner.allowed:
            return _nested_block(inner)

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
        return SandboxDecision(allowed=True, reason="No executable tokens (scan found nothing to execute)", command_head="")

    for c in cmds:
        peeled = _peel_wrappers(c)
        if not peeled:
            continue
        head = peeled[0]

        script = _nested_script(peeled)
        if script and script.strip():
            inner = evaluate_command(script, cwd=cwd, _depth=_depth + 1)
            if not inner.allowed:
                return _nested_block(inner)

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

    backstop = _execution_backstop(command)
    if backstop:
        return SandboxDecision(
            allowed=False,
            reason=f"7 Blocking Condition violated: destructive operation inside nested execution "
                   f"(conservative backstop: {backstop})",
            violation_type=_backstop_type(backstop),
            command_head=cmds[0][0] if cmds and cmds[0] else "",
        )

    return SandboxDecision(
        allowed=True,
        reason="Command passed semantic sandbox verification",
        command_head=cmds[0][0] if cmds and cmds[0] else "",
    )
