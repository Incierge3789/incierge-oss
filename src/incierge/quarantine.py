#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: Apache-2.0
"""incierge.quarantine - the patch quarantine: a model-free, isolated replay of what a diff can break.

A hotpatch (or an AI-written pull request) must not blow itself up in your checkout. ``quarantine_check`` applies the
diff in a throw-away ``git worktree add --detach`` (the caller's checkout is never touched), runs the checks you name
there, and reports one verdict:

    pass          every check ran and passed (and at least one check ran)
    fail          a check ran and failed: the patch is blocked
    unmeasurable  the patch does not apply, the diff is empty, no check was given, a check could not run (command
                  missing, timeout, a model runner refused) or ran no test. NEVER a pass: "0 checks ran" and
                  "could not look" are not "nothing was wrong", and unmeasurable is distinct from fail.

Combination: any fail -> fail; else any unmeasurable (or nothing ran) -> unmeasurable; else pass.

Zero model calls, enforced: every child runs with the model-API credentials removed from its environment and
``INCIERGE_NO_MODEL=1``; a check that is itself a model runner (claude / codex / cursor-agent / agy / ...) is refused
and never started.

CLI: ``incierge quarantine check --repo PATH (--sha X | --range A..B | --patch FILE) --check "CMD" [--check ...] [--json]``
exit code 0 pass / 1 fail / 2 unmeasurable.  ``INCIERGE_QUARANTINE_TIMEOUT_S`` bounds the whole run (default 600).
"""
from __future__ import annotations

import os
import re
import shlex
import shutil
import signal
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Callable, Dict, List, Optional, Sequence, Tuple

auto_publish = False  # a quarantine verdict is read by the caller; nothing is sent anywhere

SCHEMA = "incierge.quarantine.v1"
RESULTS = ("pass", "fail", "unmeasurable")
RC = {"pass": 0, "fail": 1, "unmeasurable": 2}
DEFAULT_TIMEOUT_S = 600.0
CHECK_TIMEOUT_S = 300.0

NO_MODEL_MARK = "INCIERGE_NO_MODEL"
# Environment variables a model runner / API client reads its credential or endpoint from.
_MODEL_ENV = re.compile(
    r"^(ANTHROPIC|OPENAI|AZURE_OPENAI|GEMINI|GOOGLE_API|GOOGLE_GENAI|GOOGLE_GENERATIVE|GENAI|VERTEX|MISTRAL|COHERE|"
    r"XAI|GROQ|DEEPSEEK|OPENROUTER|TOGETHER|PERPLEXITY|REPLICATE|HUGGINGFACE|HF_TOKEN|CURSOR_API|CODEX|AGY|"
    r"CLAUDE_CODE_OAUTH|CLAUDE_API|CLAUDECODE)", re.I)
# Command names that are a model runner: a session / agent / completion CLI.
MODEL_RUNNERS = frozenset((
    "claude", "codex", "cursor-agent", "cursor", "agy", "gemini", "aider", "ollama", "llm", "opencode", "amp",
    "goose", "muse", "llama-cli", "llama-server", "mlx_lm"))

Runner = Callable[[List[str], str, Dict[str, str], float], Tuple[Optional[int], str, str]]


# ---------------------------------------------------------------- no-model enforcement

def model_free_env(env: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    """``env`` without any model credential / endpoint variable, plus the no-model mark every child can read."""
    src = os.environ if env is None else env
    out = {k: v for k, v in src.items() if not _MODEL_ENV.match(k)}
    out[NO_MODEL_MARK] = "1"
    return out


def is_model_command(argv: Sequence[str]) -> str:
    """The model runner a command starts ('' = none): the basename of any word of the command that is a model runner
    (``env X=1 claude ...``, ``bash -c "codex exec"``, ``python3 -m mlx_lm``), looked at as a word, not a substring."""
    for word in [str(a) for a in argv or []]:
        for tok in re.split(r"[\s;&|()]+", word):
            name = Path(tok).name if tok else ""
            if name in MODEL_RUNNERS:
                return name
    return ""


# ---------------------------------------------------------------- running a command (bounded, model-free)

def default_runner(argv: List[str], cwd: str, env: Dict[str, str], timeout: float):
    """(rc, stdout, stderr); rc None = no end within ``timeout`` (its process group is ended) or could not start."""
    try:
        proc = subprocess.Popen(argv, cwd=cwd, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                                errors="replace", start_new_session=(os.name != "nt"))
    except OSError as exc:
        return None, "", "%s: %s" % (type(exc).__name__, exc)
    try:
        out, err = proc.communicate(timeout=timeout)
        return proc.returncode, out, err
    except subprocess.TimeoutExpired:
        try:
            if os.name != "nt":
                os.killpg(proc.pid, signal.SIGKILL)
            else:
                proc.kill()
        except OSError as exc:
            import sys
            print("[incierge.quarantine] process %s not ended (%s)" % (proc.pid, exc), file=sys.stderr)
        out, err = proc.communicate()
        return None, out or "", (err or "") + "\n[incierge.quarantine] no end in %g s: ended" % timeout


def runs_pytest(argv: Sequence[str]) -> bool:
    """Is this check a pytest run? Decided on command tokens (``pytest``, ``py.test`` or ``-m pytest``), never on a
    substring: an interpreter living under a path that contains "pytest" is not a pytest run, and reading its plain
    exit code 3 as "pytest did not run" would turn a real failure into unmeasurable."""
    tokens: list = []
    for a in argv:
        try:
            tokens.extend(shlex.split(str(a)))
        except ValueError:
            tokens.extend(str(a).split())
    for i, t in enumerate(tokens):
        base = os.path.basename(t)
        if base in ("pytest", "py.test"):
            return True
        if t == "pytest" and i > 0 and tokens[i - 1] == "-m":
            return True
    return False


def read_check_run(argv: Sequence[str], rc: Optional[int], stdout: str, stderr: str) -> dict:
    """What one check run measured: ``{"state": "measured"|"unmeasurable", "why"}``. A run that did not start, did not
    finish, or collected / ran no test is unmeasurable: a zero is never "no finding"."""
    text = "%s\n%s" % (stdout, stderr)
    if rc is None:
        return {"state": "unmeasurable", "why": "the check did not finish or could not start"}
    if rc in (126, 127) and re.search(r"not found|No such file|not executable|Permission denied", text):
        return {"state": "unmeasurable", "why": "the check command could not be run (exit %d)" % rc}
    if runs_pytest(argv):
        if rc == 5:
            return {"state": "unmeasurable", "why": "pytest collected no test"}
        if rc in (2, 3, 4):
            return {"state": "unmeasurable", "why": "pytest did not run (exit %d: interrupted / internal / usage)" % rc}
    results = re.findall(r"test result: \w+\. (\d+) passed; (\d+) failed", text)
    if results and sum(int(p) + int(f) for p, f in results) == 0:
        return {"state": "unmeasurable", "why": "cargo test ran no test"}
    if re.search(r"^Ran 0 tests? in ", text, re.M):
        return {"state": "unmeasurable", "why": "unittest ran no test"}
    if re.search(r"(?m)^no tests ran\b|\b0 passed\b.*\bno tests ran\b", text) and rc != 0:
        return {"state": "unmeasurable", "why": "the suite ran no test"}
    return {"state": "measured", "why": ""}


def run_check(command: str, cwd: str, *, runner: Optional[Runner] = None, timeout: float = CHECK_TIMEOUT_S) -> dict:
    """One check command -> ``{"kind", "id", "result", "why", "rc"}``. A model runner is refused (unmeasurable, never
    started); a run that measured nothing is unmeasurable; rc 0 is a pass; any other measured rc is a fail."""
    item = {"kind": "check", "id": command, "result": "unmeasurable", "why": "", "rc": None}
    try:
        argv = shlex.split(command)
    except ValueError as exc:
        item["why"] = "the check command cannot be parsed (%s)" % exc
        return item
    if not argv:
        item["why"] = "the check command is empty"
        return item
    model = is_model_command(argv)
    if model:
        item.update(why="refused: `%s` is a model runner (zero model calls)" % model, refused=True)
        return item
    rc, out, err = (runner or default_runner)(argv, cwd, model_free_env(), timeout)
    item["rc"] = rc
    read = read_check_run(argv, rc, out or "", err or "")
    item["tail"] = (((out or "")[-400:]) + "\n" + ((err or "")[-200:])).strip()
    if read["state"] == "unmeasurable":
        item["why"] = read["why"]
    elif rc == 0:
        item.update(result="pass", why="")
    else:
        item.update(result="fail", why="exit %s" % rc)
    return item


def combine(results: Sequence[str]) -> str:
    """fail if any fail; else unmeasurable if any unmeasurable OR there is nothing (0 items is never pass); else pass."""
    if any(r == "fail" for r in results):
        return "fail"
    if not results or any(r != "pass" for r in results):
        return "unmeasurable"
    return "pass"


# ---------------------------------------------------------------- git

def _git(repo, *args, timeout=300, inp=None):
    cp = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, timeout=timeout, check=False,
                        input=inp)
    return cp.returncode, cp.stdout, cp.stderr


def resolve_diff(repo: Path, patch: Optional[Path], rng: Optional[str], sha: Optional[str]) -> Tuple[str, str, str]:
    """(base_sha, patch_text, why): the commit the patch applies to and the patch. why != '' = could not be read."""
    if patch is not None:
        try:
            text = Path(patch).read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            return "", "", "unreadable: patch %s (%s)" % (patch, type(exc).__name__)
        rc, out, err = _git(repo, "rev-parse", "--verify", "HEAD^{commit}")
        return (out.strip(), text, "") if rc == 0 else ("", "", "no HEAD in %s: %s" % (repo, err.strip()[:120]))
    if sha:
        rng = "%s^..%s" % (sha, sha)
    if not rng or ".." not in rng:
        return "", "", "no diff given: pass --patch, --range A..B or --sha X"
    a, b = rng.split("..", 1)
    rc, base, err = _git(repo, "rev-parse", "--verify", "%s^{commit}" % a)
    if rc != 0:
        return "", "", "unreadable: %s is not a commit (%s)" % (a, err.strip()[:120])
    rc, out, err = _git(repo, "diff", "--binary", "%s..%s" % (a, b))
    if rc != 0:
        return "", "", "unreadable: the range could not be read (%s)" % err.strip()[:120]
    return base.strip(), out, ""


def total_timeout() -> float:
    try:
        return float(os.environ.get("INCIERGE_QUARANTINE_TIMEOUT_S") or DEFAULT_TIMEOUT_S)
    except ValueError:
        import sys
        print("[incierge.quarantine] INCIERGE_QUARANTINE_TIMEOUT_S is not a number: default used", file=sys.stderr)
        return DEFAULT_TIMEOUT_S


def _unmeasurable_item(kind: str, sid: str, why: str) -> dict:
    return {"kind": kind, "id": sid, "result": "unmeasurable", "why": why}


# ---------------------------------------------------------------- the quarantine

def quarantine_check(repo, *, patch=None, rng: Optional[str] = None, sha: Optional[str] = None,
                     checks: Sequence[str] = (), runner: Optional[Runner] = None, timeout_s: Optional[float] = None,
                     clock: Callable[[], float] = time.monotonic, tree_base: Optional[Path] = None,
                     stage: Optional[Callable[..., List[dict]]] = None) -> dict:
    """Apply the diff in an isolated worktree and run the named checks there. See the module docstring for the
    verdicts. ``runner(argv, cwd, env, timeout) -> (rc, out, err)`` is injectable. ``stage`` is an optional extra item
    producer ``stage(repo=, tree=, base_tree=, base=, changed=, doc=, timeout=) -> [items]`` (the oracle stage, ``incierge.oracles``);
    its items are folded into the same combination."""
    t0 = clock()
    budget = total_timeout() if timeout_s is None else float(timeout_s)
    repo = Path(os.path.expanduser(str(repo)))
    doc: dict = {"schema": SCHEMA, "repo": str(repo), "model_calls": 0, "auto_publish": auto_publish, "items": [],
                 "result": "unmeasurable", "rc": RC["unmeasurable"], "why": ""}

    def done(result: str, why: str = "") -> dict:
        doc["result"], doc["rc"], doc["why"] = result, RC[result], why or doc["why"]
        doc["elapsed_s"] = round(clock() - t0, 2)
        doc["counts"] = {k: sum(1 for i in doc["items"] if i["result"] == k) for k in RESULTS}
        return doc

    if not (repo / ".git").exists():
        return done("unmeasurable", "not measurable: %s is not a git checkout" % repo)
    if not checks and stage is None:
        return done("unmeasurable", "no --check was given: 0 checks is not a pass")
    base, text, why = resolve_diff(repo, Path(patch) if patch else None, rng, sha)
    doc["base"] = base
    if why:
        return done("unmeasurable", why)
    if not text.strip():
        return done("unmeasurable", "the diff is empty: nothing to quarantine (0 changes is not a pass)")
    parent = Path(tree_base) if tree_base else Path(tempfile.mkdtemp(prefix="incierge-quarantine-"))
    parent.mkdir(parents=True, exist_ok=True)
    tree = parent / "tree"
    base_tree = parent / "base"
    try:
        rc, _, err = _git(repo, "worktree", "add", "-q", "--detach", str(tree), base)
        if rc != 0:
            return done("unmeasurable", "the isolated worktree was not created: %s" % err.strip()[:160])
        pf = parent / "quarantine.diff"
        pf.write_text(text, encoding="utf-8")
        rc, _, err = _git(tree, "apply", "--whitespace=nowarn", str(pf))
        if rc != 0:
            return done("unmeasurable", "the patch does not apply to %s: %s" % (base[:12], err.strip()[:200]))
        _git(tree, "add", "-A")
        rc, names, _ = _git(tree, "diff", "--cached", "--name-only")
        changed = [n for n in names.splitlines() if n.strip()]
        doc["changed_paths"] = changed
        if rc != 0 or not changed:
            return done("unmeasurable", "the applied patch changed no path that git can list (0 paths is not a pass)")

        def left() -> float:
            return budget - (clock() - t0)

        results: List[dict] = []
        for cmd in checks:
            if left() <= 0:
                results.append(_unmeasurable_item("check", cmd, "time budget of %g s used (INCIERGE_QUARANTINE_TIMEOUT_S)" % budget))
                continue
            results.append(run_check(cmd, str(tree), runner=runner, timeout=max(1.0, min(left(), CHECK_TIMEOUT_S))))
        if stage is not None:
            results.extend(stage(repo=repo, tree=tree, base_tree=base_tree, base=base, changed=changed, doc=doc,
                                 timeout=max(1.0, left())))
        doc["items"] = results
        verdict = combine([i["result"] for i in results])
        why = "" if verdict == "pass" else "; ".join(
            "%s:%s %s (%s)" % (i["kind"], i["id"], i["result"], i.get("why", ""))
            for i in results if i["result"] != "pass")[:600]
        return done(verdict, why)
    except (OSError, subprocess.SubprocessError) as exc:
        return done("unmeasurable", "not measurable: %s: %s" % (type(exc).__name__, exc))
    finally:
        _git(repo, "worktree", "remove", "--force", str(tree), timeout=120)
        _git(repo, "worktree", "remove", "--force", str(base_tree), timeout=120)
        _git(repo, "worktree", "prune")
        if not tree_base:
            shutil.rmtree(parent, ignore_errors=True)
